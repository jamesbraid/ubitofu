# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Tests for rewriting committed object ids to their re-homed replacements."""

from __future__ import annotations

import json
import shutil
from pathlib import Path, PurePosixPath

import pytest
from hypothesis import given
from hypothesis import strategies as st

from ubitofu.errors import UbitofuError
from ubitofu.id_migration import (
    FindingReason,
    IdMigrationPlan,
    IdReplacement,
    LiteralReplacement,
    ReferenceReplacement,
    commit_id_migration,
    plan_id_migration,
    proposed_id_migration_files,
)
from ubitofu.module_index import ModuleIndex, index_effective_module, reindex_module
from ubitofu.reconcile_model import FileIdentity
from ubitofu.runtime import runtime_session

_FIXTURES = Path(__file__).parent / "fixtures" / "id_migration"

ZONE_IOT = "a10000000000000000000001"
ZONE_LAN = "a10000000000000000000002"
NET_IOT = "a20000000000000000000001"
NET_WG = "a20000000000000000000002"
PEER = "a30000000000000000000001"
GROUP = "a50000000000000000000001"
GROUP_JSON = "a50000000000000000000002"
ABSENT = "a90000000000000000000099"


def _uuid(suffix: str) -> str:
    return f"00000000-0000-4000-8000-0000000000{suffix}"


_FIXTURE_MAP: dict[str, IdReplacement] = {
    ZONE_IOT: ReferenceReplacement("unifi_firewall_zone.iot.id", import_id=_uuid("a1")),
    ZONE_LAN: LiteralReplacement(_uuid("a2")),
    NET_IOT: ReferenceReplacement("unifi_network.iot.id", import_id=_uuid("b1")),
    NET_WG: LiteralReplacement(_uuid("b2")),
    PEER: LiteralReplacement(_uuid("c1")),
    GROUP: LiteralReplacement(_uuid("e1")),
    GROUP_JSON: LiteralReplacement(_uuid("e2")),
    ABSENT: LiteralReplacement(_uuid("f9")),
}


def _fixture_module(tmp_path: Path) -> ModuleIndex:
    shutil.copy(_FIXTURES / "before.tf", tmp_path / "main.tf")
    shutil.copy(_FIXTURES / "legacy.tf.json", tmp_path / "legacy.tf.json")
    return index_effective_module(workdir=tmp_path)


def _module(tmp_path: Path, source: bytes, name: str = "main.tf") -> ModuleIndex:
    (tmp_path / name).write_bytes(source)
    return index_effective_module(workdir=tmp_path)


def _rewritten(plan: IdMigrationPlan, name: str = "main.tf") -> bytes:
    return dict(plan.candidates)[PurePosixPath(name)]


def test_fixture_rewrite_matches_golden_bytes(tmp_path: Path) -> None:
    """Catches any byte drift outside the id literals, including comments and alignment."""
    plan = plan_id_migration(_fixture_module(tmp_path), _FIXTURE_MAP)

    assert [path for path, _ in plan.candidates] == [PurePosixPath("main.tf")]
    assert _rewritten(plan) == (_FIXTURES / "after.tf").read_bytes()


def test_fixture_reports_every_rewrite_with_its_location(tmp_path: Path) -> None:
    """Catches a rewrite the caller cannot locate, attribute, or check."""
    plan = plan_id_migration(_fixture_module(tmp_path), _FIXTURE_MAP)

    assert [
        (
            item.line,
            item.kind,
            item.owner,
            item.attribute_path,
            item.old_id,
            item.replacement,
            item.reference_target,
            item.target_exists,
        )
        for item in plan.rewrites
    ] == [
        (5, "import_id", "unifi_firewall_zone.iot", ("id",), ZONE_IOT, _uuid("a1"), None, None),
        (10, "import_id", "unifi_firewall_zone.lan", ("id",), ZONE_LAN, _uuid("a2"), None, None),
        (15, "import_id", "unifi_network.iot", ("id",), NET_IOT, _uuid("b1"), None, None),
        (20, "import_id", "unifi_wireguard_peer.laptop", ("id",), NET_WG, _uuid("b2"), None, None),
        (20, "import_id", "unifi_wireguard_peer.laptop", ("id",), PEER, _uuid("c1"), None, None),
        (25, "import_id", "unifi_user_group.limited", ("id",), GROUP, _uuid("e1"), None, None),
        (
            31, "reference", "unifi_firewall_zone.iot", ("network_ids", 0), NET_IOT,
            "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (
            46, "reference", "unifi_firewall_policy.iot_to_lan", ("source", "zone_id"), ZONE_IOT,
            "unifi_firewall_zone.iot.id", "unifi_firewall_zone.iot", True,
        ),
        (
            51, "literal", "unifi_firewall_policy.iot_to_lan", ("destination", "zone_id"),
            ZONE_LAN, _uuid("a2"), None, None,
        ),
        (
            52, "reference", "unifi_firewall_policy.iot_to_lan", ("destination", "network_ids", 0),
            NET_IOT, "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (62, "literal", "unifi_network.iot", ("user_group_id",), GROUP, _uuid("e1"), None, None),
        (
            73, "reference", "unifi_port_profile.trunk", ("native_networkconf_id",), NET_IOT,
            "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (
            78, "reference", "unifi_wlan.iot", ("network_id",), NET_IOT,
            "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (79, "literal", "unifi_wlan.iot", ("user_group_id",), GROUP, _uuid("e1"), None, None),
        (
            85, "reference", "unifi_device.core_switch", ("mgmt_network_id",), NET_IOT,
            "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (
            89, "reference", "unifi_device.core_switch",
            ("port_override", "native_networkconf_id"), NET_IOT,
            "unifi_network.iot.id", "unifi_network.iot", True,
        ),
        (94, "literal", "data.unifi_network.default", ("id",), NET_WG, _uuid("b2"), None, None),
    ]


def test_rewrite_spans_select_exactly_the_replaced_bytes(tmp_path: Path) -> None:
    """Catches a reported span that disagrees with the bytes actually replaced."""
    module = _fixture_module(tmp_path)
    plan = plan_id_migration(module, _FIXTURE_MAP)
    source = (_FIXTURES / "before.tf").read_bytes()

    for item in plan.rewrites:
        selected = source[item.span.start : item.span.end]
        if item.kind == "reference":
            assert selected == f'"{item.old_id}"'.encode()
        else:
            assert selected == item.old_id.encode()


def test_fixture_reports_stale_unrewritable_and_read_only_ids(tmp_path: Path) -> None:
    """Catches silently skipping ids the caller still has to deal with."""
    plan = plan_id_migration(_fixture_module(tmp_path), _FIXTURE_MAP)

    assert [
        (str(item.source_path), item.line, item.reason, item.owner, item.attribute_path, item.value)
        for item in plan.findings
    ] == [
        (
            "legacy.tf.json", None, "json_source_read_only", "unifi_user_group.legacy", ("id",),
            GROUP_JSON,
        ),
        (
            "legacy.tf.json", None, "json_source_read_only", "unifi_wlan.legacy",
            ("network_id",), NET_IOT,
        ),
        (
            "legacy.tf.json", None, "unmapped_object_id", "unifi_wlan.legacy",
            ("user_group_id",), "a50000000000000000000009",
        ),
        (
            "main.tf", 38, "unmapped_object_id", "unifi_firewall_zone.lan", ("network_ids", 0),
            "a20000000000000000000003",
        ),
        (
            "main.tf", 47, "unmapped_object_id", "unifi_firewall_policy.iot_to_lan",
            ("source", "ip_group_id"), "a70000000000000000000001",
        ),
        (
            "main.tf", 52, "unmapped_object_id", "unifi_firewall_policy.iot_to_lan",
            ("destination", "network_ids", 1), "a20000000000000000000003",
        ),
        (
            "main.tf", 80, "unmapped_object_id", "unifi_wlan.iot", ("radius_profile_id",),
            "a60000000000000000000001",
        ),
        ("main.tf", 98, "outside_resource_or_data", "locals", ("iot_zone",), ZONE_IOT),
        (
            "main.tf", 104, "nonstructural_expression", "unifi_firewall_policy.computed",
            ("source", "zone_id"), ZONE_IOT,
        ),
    ]
    assert plan.not_found == (ABSENT,)


def test_second_run_over_the_rewritten_module_changes_nothing(tmp_path: Path) -> None:
    """Catches a rewrite that is not idempotent or that refuses its own output."""
    module = _fixture_module(tmp_path)
    first = plan_id_migration(module, _FIXTURE_MAP)
    second = plan_id_migration(reindex_module(module, first.candidates), _FIXTURE_MAP)

    assert second.rewrites == ()
    assert second.candidates == ()
    assert ZONE_IOT not in second.not_found  # still reported: the locals literal
    assert {ZONE_LAN, NET_WG, PEER, ABSENT} <= set(second.not_found)


def test_json_sources_are_reported_but_never_edited(tmp_path: Path) -> None:
    """Catches editing a .tf.json source the rest of ubitofu treats as read only."""
    module = _module(
        tmp_path,
        (_FIXTURES / "legacy.tf.json").read_bytes(),
        name="legacy.tf.json",
    )
    plan = plan_id_migration(
        module, {NET_IOT: ReferenceReplacement("unifi_network.iot.id")}
    )

    assert plan.candidates == ()
    assert plan.rewrites == ()
    assert [(item.reason, item.value) for item in plan.findings] == [
        ("unmapped_object_id", "a50000000000000000000002"),
        ("json_source_read_only", NET_IOT),
        ("unmapped_object_id", "a50000000000000000000009"),
    ]
    assert plan.not_found == ()


def test_json_findings_follow_list_positions_numerically(tmp_path: Path) -> None:
    """Catches reporting position 10 of a long id list before position 2."""
    ids = [f"a2{position:022d}" for position in range(12)]
    module = _module(
        tmp_path,
        json.dumps({"resource": {"unifi_x": {"a": {"network_ids": ids}}}}).encode(),
        name="legacy.tf.json",
    )
    plan = plan_id_migration(module, {ABSENT: LiteralReplacement(_uuid("f9"))})

    assert [item.attribute_path for item in plan.findings] == [
        ("network_ids", position) for position in range(12)
    ]
    assert [item.value for item in plan.findings] == ids


@pytest.mark.parametrize(
    "value",
    [
        f"x{ZONE_IOT}",
        f"{ZONE_IOT}x",
        f"{ZONE_IOT} ",
        f"{ZONE_IOT}{ZONE_IOT}",
        ZONE_IOT.upper(),
        f"{ZONE_IOT}:{ZONE_LAN}",
    ],
)
def test_partial_and_composite_resource_literals_are_left_alone(
    tmp_path: Path, value: str
) -> None:
    """Catches substring replacement or component splitting outside import ids."""
    source = f'resource "unifi_x" "a" {{\n  zone_id = "{value}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert plan.rewrites == ()
    assert plan.not_found == (ZONE_IOT,)


@pytest.mark.parametrize(
    ("import_id", "expected"),
    [
        (ZONE_IOT, _uuid("a1")),
        (f"default:{ZONE_IOT}", f"default:{_uuid('a1')}"),
        (f"{ZONE_IOT}:{ZONE_IOT}", f"{_uuid('a1')}:{_uuid('a1')}"),
        (f"{ZONE_IOT}:{ZONE_LAN}", f"{_uuid('a1')}:{ZONE_LAN}"),
        (f"{ZONE_IOT}x:default", f"{ZONE_IOT}x:default"),
        (f"default:x{ZONE_IOT}", f"default:x{ZONE_IOT}"),
    ],
)
def test_import_ids_rewrite_only_whole_components(
    tmp_path: Path, import_id: str, expected: str
) -> None:
    """Catches rewriting part of a composite import id component."""
    source = f'import {{\n  to = unifi_x.a\n  id = "{import_id}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    output = dict(plan.candidates).get(PurePosixPath("main.tf"), source)
    assert output == source.replace(import_id.encode(), expected.encode())


def test_crlf_unicode_and_comments_survive_byte_for_byte(tmp_path: Path) -> None:
    """Catches newline normalization or offset drift after multi-byte text."""
    source = (
        "# zone für IoT — " + ZONE_IOT + "\r\n"
        'resource "unifi_firewall_policy" "ü" {\r\n'
        '  name    = "Zoné ✓"\r\n'
        '  zone_id = "' + ZONE_IOT + '" /* ' + ZONE_IOT + " */\r\n"
        "  // " + ZONE_IOT + "\r\n"
        "}"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    expected = source.replace(
        f'"{ZONE_IOT}"'.encode(), f'"{_uuid("a1")}"'.encode()
    )
    assert _rewritten(plan) == expected
    assert [item.line for item in plan.rewrites] == [4]


def test_nested_lists_objects_and_blocks_are_rewritten_element_by_element(
    tmp_path: Path,
) -> None:
    """Catches reformatting a list or object while replacing one of its elements."""
    source = (
        'resource "unifi_x" "a" {\n'
        "  network_ids = [ \"" + NET_IOT + "\" ,\"" + NET_WG + "\",\n"
        "    \"keep\", # trailing\n"
        "  ]\n"
        "  rules = [{ ids = [[\"" + NET_IOT + "\"]] }]\n"
        "  outer {\n"
        "    inner {\n"
        "      id = \"" + NET_WG + "\"\n"
        "    }\n"
        "  }\n"
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source),
        {
            NET_IOT: ReferenceReplacement("unifi_network.iot.id"),
            NET_WG: LiteralReplacement(_uuid("b2")),
        },
    )

    assert _rewritten(plan) == (
        'resource "unifi_x" "a" {\n'
        "  network_ids = [ unifi_network.iot.id ,\"" + _uuid("b2") + "\",\n"
        "    \"keep\", # trailing\n"
        "  ]\n"
        "  rules = [{ ids = [[unifi_network.iot.id]] }]\n"
        "  outer {\n"
        "    inner {\n"
        "      id = \"" + _uuid("b2") + "\"\n"
        "    }\n"
        "  }\n"
        "}\n"
    ).encode()
    assert [item.attribute_path for item in plan.rewrites] == [
        ("network_ids", 0),
        ("network_ids", 1),
        ("rules", 0, "ids", 0, 0),
        ("outer", "inner", "id"),
    ]
    assert [item.target_exists for item in plan.rewrites] == [False, None, False, None]


def test_interpolations_heredocs_keys_and_references_are_left_alone(tmp_path: Path) -> None:
    """Catches rewriting an id that is not a whole quoted string value."""
    source = (
        'resource "unifi_x" "a" {\n'
        '  t = "${var.p}' + ZONE_IOT + '"\n'
        '  u = "' + ZONE_IOT + '${var.s}"\n'
        "  h = <<EOT\n" + ZONE_IOT + "\nEOT\n"
        "  r = unifi_firewall_zone.iot.id\n"
        '  m = { "' + ZONE_IOT + '" = true }\n'
        '  c = var.on ? "' + ZONE_IOT + '" : null\n'
        '  p = ("' + ZONE_IOT + '")\n'
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert [(item.reason, item.attribute_path) for item in plan.findings] == [
        ("nonstructural_expression", ("m",)),
        ("nonstructural_expression", ("c",)),
        ("nonstructural_expression", ("p",)),
    ]


def test_escaped_literal_is_reported_instead_of_rewritten(tmp_path: Path) -> None:
    """Catches splicing an id into a literal whose bytes are not its value."""
    escaped = ZONE_IOT[:-1] + "\\u0031"
    source = f'resource "unifi_x" "a" {{\n  zone_id = "{escaped}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert [(item.reason, item.value, item.line) for item in plan.findings] == [
        ("escaped_literal", ZONE_IOT, 2)
    ]
    assert plan.not_found == ()


def test_hcl_only_escapes_are_skipped_not_fatal(tmp_path: Path) -> None:
    """Catches a long unicode escape, which JSON cannot decode, aborting the whole plan."""
    source = (
        'resource "unifi_x" "a" {\n'
        '  name    = "\\U0001F600"\n'
        f'  zone_id = "{ZONE_IOT}"\n'
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert [item.attribute_path for item in plan.rewrites] == [("zone_id",)]
    assert plan.findings == ()


def test_reference_targets_are_checked_against_the_rewritten_module(tmp_path: Path) -> None:
    """Catches a reference replacement that silently leaves a dangling address."""
    source = (
        'data "unifi_firewall_zone" "internal" {\n  name = "Internal"\n}\n\n'
        'resource "unifi_x" "a" {\n'
        '  one   = "' + ZONE_IOT + '"\n'
        '  two   = "' + ZONE_LAN + '"\n'
        '  three = "' + NET_IOT + '"\n'
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source),
        {
            ZONE_IOT: ReferenceReplacement("data.unifi_firewall_zone.internal.id"),
            ZONE_LAN: ReferenceReplacement("unifi_firewall_zone.missing.id"),
            NET_IOT: ReferenceReplacement("var.network_id"),
        },
    )

    assert [
        (item.replacement, item.reference_target, item.target_exists) for item in plan.rewrites
    ] == [
        ("data.unifi_firewall_zone.internal.id", "data.unifi_firewall_zone.internal", True),
        ("unifi_firewall_zone.missing.id", "unifi_firewall_zone.missing", False),
        ("var.network_id", "var.network_id", None),
    ]


@pytest.mark.parametrize(
    ("mapping", "message"),
    [
        ({"": LiteralReplacement(_uuid("a1"))}, "not a 24-hex or UUID object id"),
        ({"not-an-object-id": LiteralReplacement(_uuid("a1"))}, "not a 24-hex or UUID object id"),
        ({ZONE_IOT: LiteralReplacement("")}, "empty or not a plain id"),
        ({ZONE_IOT: LiteralReplacement('a"b')}, "empty or not a plain id"),
        ({ZONE_IOT: LiteralReplacement("site:x")}, "empty or not a plain id"),
        ({ZONE_IOT: ReferenceReplacement("unifi_x.a.id", import_id="")}, "empty or not"),
        ({ZONE_IOT: LiteralReplacement(ZONE_IOT)}, "maps to itself"),
        (
            {ZONE_IOT: LiteralReplacement(ZONE_LAN), ZONE_LAN: LiteralReplacement(_uuid("a2"))},
            "both an old and a new id",
        ),
        (
            {ZONE_IOT: LiteralReplacement(ZONE_LAN), ZONE_LAN: LiteralReplacement(ZONE_IOT)},
            "both an old and a new id",
        ),
        (
            {
                ZONE_IOT: ReferenceReplacement("unifi_x.a.id", import_id=ZONE_LAN),
                ZONE_LAN: LiteralReplacement(_uuid("a2")),
            },
            "both an old and a new id",
        ),
        (
            {ZONE_IOT: LiteralReplacement(_uuid("a1")), ZONE_LAN: LiteralReplacement(_uuid("a1"))},
            "map to the same new id",
        ),
        (
            {
                ZONE_IOT: ReferenceReplacement("unifi_x.a.id"),
                ZONE_LAN: ReferenceReplacement("unifi_x.a.id"),
            },
            rf"^old ids {ZONE_IOT} and {ZONE_LAN} map to the same reference$",
        ),
        ({ZONE_IOT: ReferenceReplacement("")}, "not one line"),
        ({ZONE_IOT: ReferenceReplacement(" unifi_x.a.id")}, "not one line"),
        ({ZONE_IOT: ReferenceReplacement("unifi_x.a.id\n")}, "not one line"),
        ({ZONE_IOT: ReferenceReplacement("unifi_x.a\n.id")}, "not one line"),
        ({ZONE_IOT: ReferenceReplacement('"quoted"')}, "not a plain reference"),
        ({ZONE_IOT: ReferenceReplacement("upper(unifi_x.a.id)")}, "not a plain reference"),
        ({ZONE_IOT: ReferenceReplacement("unifi_x.a.id }")}, "does not parse"),
        ({ZONE_IOT: ReferenceReplacement("unifi_x.a")}, "does not name a block attribute"),
        ({ZONE_IOT: ReferenceReplacement("data.unifi_x.a")}, "does not name a block attribute"),
    ],
)
def test_invalid_maps_are_rejected_before_planning(
    tmp_path: Path, mapping: dict[str, IdReplacement], message: str
) -> None:
    """Catches a map whose result depends on rewrite order or cannot be spliced safely."""
    module = _module(tmp_path, b'resource "unifi_x" "a" {\n  name = "a"\n}\n')
    with pytest.raises(ValueError, match=message):
        plan_id_migration(module, mapping)


def test_new_id_owned_by_a_different_imported_object_is_rejected(tmp_path: Path) -> None:
    """Catches merging two imported objects onto one id."""
    source = (
        f'import {{\n  to = unifi_x.a\n  id = "{ZONE_IOT}"\n}}\n\n'
        f'import {{\n  to = unifi_x.b\n  id = "default:{_uuid("a1")}"\n}}\n'
    ).encode()
    module = _module(tmp_path, source)

    with pytest.raises(ValueError, match="already belongs to unifi_x.b"):
        plan_id_migration(module, {ZONE_IOT: LiteralReplacement(_uuid("a1"))})


def test_new_id_already_present_without_the_old_id_is_accepted(tmp_path: Path) -> None:
    """Catches refusing a map whose objects were already migrated."""
    source = f'import {{\n  to = unifi_x.a\n  id = "{_uuid("a1")}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert plan.not_found == (ZONE_IOT,)


def test_reference_replacement_for_an_import_id_needs_a_literal(tmp_path: Path) -> None:
    """Catches writing an expression into an import id, which must stay literal."""
    source = f'import {{\n  to = unifi_x.a\n  id = "default:{ZONE_IOT}"\n}}\n'.encode()
    module = _module(tmp_path, source)

    with pytest.raises(ValueError, match="import id for unifi_x.a must stay literal"):
        plan_id_migration(module, {ZONE_IOT: ReferenceReplacement("unifi_x.a.id")})


def test_reference_to_the_owning_block_is_rejected(tmp_path: Path) -> None:
    """Catches producing a self-referential resource OpenTofu refuses to plan."""
    source = f'resource "unifi_x" "a" {{\n  parent_id = "{ZONE_IOT}"\n}}\n'.encode()
    module = _module(tmp_path, source)

    with pytest.raises(ValueError, match="unifi_x.a would reference itself"):
        plan_id_migration(module, {ZONE_IOT: ReferenceReplacement("unifi_x.a.id")})


def test_uuid_ids_are_mapped_and_reported_like_hex_ids(tmp_path: Path) -> None:
    """Catches treating Network 11 UUIDs as opaque strings once they are the current ids."""
    stale = _uuid("d9")
    source = (
        'resource "unifi_x" "a" {\n'
        f'  zone_id     = "{_uuid("a1")}"\n'
        f'  network_ids = ["{stale}", "{_uuid("a1").upper()}", "not-{stale}"]\n'
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source),
        {_uuid("a1"): ReferenceReplacement("unifi_firewall_zone.iot.id")},
    )

    assert [(item.attribute_path, item.replacement) for item in plan.rewrites] == [
        (("zone_id",), "unifi_firewall_zone.iot.id")
    ]
    assert [(item.reason, item.attribute_path, item.value) for item in plan.findings] == [
        ("unmapped_object_id", ("network_ids", 0), stale),
        ("unmapped_object_id", ("network_ids", 1), _uuid("a1").upper()),
    ]


@pytest.mark.parametrize(
    "old_id",
    [
        "00000000-0000-4000-8000-00000000000",
        "00000000-0000-4000-8000-0000000000000",
        "0000000000004000800000000000000a",
        "g0000000-0000-4000-8000-000000000000",
        "a1000000000000000000000",
    ],
)
def test_near_miss_object_ids_are_rejected(tmp_path: Path, old_id: str) -> None:
    """Catches widening the old-id shape past 24-hex and dashed UUIDs."""
    module = _module(tmp_path, b'resource "unifi_x" "a" {\n  name = "a"\n}\n')
    with pytest.raises(ValueError, match="not a 24-hex or UUID object id"):
        plan_id_migration(module, {old_id: LiteralReplacement(_uuid("a1"))})


def test_reference_keeping_its_own_import_id_leaves_the_import_block(tmp_path: Path) -> None:
    """Catches generation having to invent a new id to keep its own import literal."""
    source = (
        'resource "unifi_vpn_server" "wg" {\n  name = "wg"\n}\n\n'
        f'resource "unifi_wireguard_peer" "laptop" {{\n  network_id = "{NET_WG}"\n}}\n\n'
        f'import {{\n  to = unifi_vpn_server.wg\n  id = "{NET_WG}"\n}}\n\n'
        f'import {{\n  to = unifi_wireguard_peer.laptop\n  id = "{NET_WG}:{PEER}"\n}}\n'
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source),
        {
            NET_WG: ReferenceReplacement("unifi_vpn_server.wg.id", import_id=NET_WG),
            PEER: ReferenceReplacement("unifi_wireguard_peer.laptop.id", import_id=PEER),
        },
    )

    assert [(item.kind, item.owner, item.replacement) for item in plan.rewrites] == [
        ("reference", "unifi_wireguard_peer.laptop", "unifi_vpn_server.wg.id")
    ]
    assert plan.rewrites[0].target_exists is True
    assert _rewritten(plan).count(NET_WG.encode()) == 2
    assert plan.findings == ()
    assert plan.not_found == ()


def test_vetoed_occurrences_stay_literal_and_report_the_veto(tmp_path: Path) -> None:
    """Catches a caller's veto being ignored or dropped from the findings."""
    source = (
        'resource "unifi_x" "a" {\n'
        f'  keep = "{ZONE_IOT}"\n'
        f'  swap = "{ZONE_IOT}"\n'
        "}\n"
    ).encode()
    calls: list[tuple[str, tuple[str | int, ...], str]] = []

    def veto(owner: str, path: tuple[str | int, ...], old_id: str) -> FindingReason | None:
        calls.append((owner, path, old_id))
        return "reference_cycle" if path == ("keep",) else None

    plan = plan_id_migration(
        _module(tmp_path, source),
        {ZONE_IOT: ReferenceReplacement("unifi_firewall_zone.iot.id")},
        veto=veto,
    )

    assert calls == [
        ("unifi_x.a", ("keep",), ZONE_IOT),
        ("unifi_x.a", ("swap",), ZONE_IOT),
    ]
    assert [item.attribute_path for item in plan.rewrites] == [("swap",)]
    assert [
        (item.reason, item.attribute_path, item.line, item.value) for item in plan.findings
    ] == [("reference_cycle", ("keep",), 2, ZONE_IOT)]
    assert plan.not_found == ()


def test_owner_scope_leaves_other_blocks_unread(tmp_path: Path) -> None:
    """Catches a scoped caller rewriting or reporting blocks it does not own."""
    source = (
        f'resource "unifi_x" "mine" {{\n  zone_id = "{ZONE_IOT}"\n  other = "{ABSENT}"\n}}\n\n'
        f'resource "unifi_x" "theirs" {{\n  zone_id = "{ZONE_IOT}"\n  other = "{ABSENT}"\n}}\n\n'
        f'import {{\n  to = unifi_x.theirs\n  id = "{ZONE_LAN}"\n}}\n'
    ).encode()
    (tmp_path / "legacy.tf.json").write_text(
        '{"resource": {"unifi_x": {"json": {"zone_id": "' + ZONE_IOT + '"}}}}'
    )
    plan = plan_id_migration(
        _module(tmp_path, source),
        {
            ZONE_IOT: ReferenceReplacement("unifi_firewall_zone.iot.id"),
            ZONE_LAN: LiteralReplacement(_uuid("a2")),
        },
        owners=frozenset({"unifi_x.mine"}),
    )

    assert [item.owner for item in plan.rewrites] == ["unifi_x.mine"]
    assert [(item.owner, item.value) for item in plan.findings] == [("unifi_x.mine", ABSENT)]
    assert plan.not_found == (ZONE_LAN,)


def test_inactive_sources_are_neither_rewritten_nor_reported(tmp_path: Path) -> None:
    """Catches editing a .tf file that a same-named .tofu file shadows."""
    source = f'resource "unifi_x" "a" {{\n  zone_id = "{ZONE_IOT}"\n}}\n'.encode()
    (tmp_path / "main.tf").write_bytes(source)
    module = _module(tmp_path, b'resource "unifi_x" "a" {\n  name = "a"\n}\n', "main.tofu")
    plan = plan_id_migration(module, {ZONE_IOT: LiteralReplacement(_uuid("a1"))})

    assert plan.candidates == ()
    assert plan.findings == ()
    assert plan.not_found == (ZONE_IOT,)


def test_inactive_source_does_not_hide_the_active_one_after_it(tmp_path: Path) -> None:
    """Catches stopping at a shadowed .tf file instead of moving on to its .tofu twin."""
    source = f'resource "unifi_x" "a" {{\n  zone_id = "{ZONE_IOT}"\n}}\n'.encode()
    (tmp_path / "main.tf").write_bytes(source)
    plan = plan_id_migration(
        _module(tmp_path, source, "main.tofu"), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert [path for path, _ in plan.candidates] == [PurePosixPath("main.tofu")]


def test_owner_scope_keeps_reading_past_blocks_it_does_not_own(tmp_path: Path) -> None:
    """Catches a scoped caller giving up at the first block it does not own."""
    source = (
        f'resource "unifi_x" "theirs" {{\n  zone_id = "{ZONE_IOT}"\n}}\n\n'
        f'resource "unifi_x" "mine" {{\n  zone_id = "{ZONE_IOT}"\n}}\n'
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source),
        {ZONE_IOT: LiteralReplacement(_uuid("a1"))},
        owners=frozenset({"unifi_x.mine"}),
    )

    assert [(item.owner, item.line) for item in plan.rewrites] == [("unifi_x.mine", 6)]


def test_reference_targets_exist_only_as_the_kind_of_block_they_name(tmp_path: Path) -> None:
    """Catches a resource standing in for a data block of the same labels."""
    source = (
        "\n"
        'resource "unifi_x" "a" {\n  name = "a"\n}\n\n'
        f'resource "unifi_y" "b" {{\n  zone_id = "{ZONE_IOT}"\n}}\n'
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: ReferenceReplacement("data.unifi_x.a.id")}
    )

    assert [(item.line, item.reference_target, item.target_exists) for item in plan.rewrites] == [
        (7, "data.unifi_x.a", False)
    ]


def test_data_targets_count_in_json_and_active_sources_only(tmp_path: Path) -> None:
    """Catches a data block in JSON going unseen, or one in a shadowed file counting."""
    (tmp_path / "a.tf").write_bytes(b'data "unifi_x" "shadowed" {\n  name = "s"\n}\n')
    (tmp_path / "b.tf.json").write_text('{"data": {"unifi_x": {"json": {"name": "j"}}}}')
    (tmp_path / "c.tf").write_bytes(b'data "unifi_x" "native" {\n  name = "n"\n}\n')
    source = (
        'resource "unifi_y" "a" {\n'
        f'  json     = "{ZONE_IOT}"\n'
        f'  shadowed = "{ZONE_LAN}"\n'
        f'  native   = "{NET_IOT}"\n'
        "}\n"
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source, "a.tofu"),
        {
            ZONE_IOT: ReferenceReplacement("data.unifi_x.json.id"),
            ZONE_LAN: ReferenceReplacement("data.unifi_x.shadowed.id"),
            NET_IOT: ReferenceReplacement("data.unifi_x.native.id"),
        },
    )

    assert [(item.attribute_path, item.target_exists) for item in plan.rewrites] == [
        (("json",), True),
        (("shadowed",), False),
        (("native",), True),
    ]


@pytest.mark.parametrize(
    ("import_id", "value"),
    [
        (f"$${{x}}:{ZONE_IOT}", f"${{x}}:{ZONE_IOT}"),
        (f"%%{{x}}:{ZONE_IOT}", f"%{{x}}:{ZONE_IOT}"),
        (f"default:{ZONE_IOT[:-1]}\\u0031", f"default:{ZONE_IOT}"),
    ],
)
def test_escaped_import_ids_are_reported_by_their_decoded_value(
    tmp_path: Path, import_id: str, value: str
) -> None:
    """Catches splicing an id into an import literal whose bytes are not its value."""
    source = f'import {{\n  to = unifi_x.a\n  id = "{import_id}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert [(item.reason, item.owner, item.value) for item in plan.findings] == [
        ("escaped_literal", "unifi_x.a", value)
    ]


def test_unmapped_import_component_is_reported_at_its_own_bytes(tmp_path: Path) -> None:
    """Catches reporting a stale composite component without saying which one."""
    stale = "a90000000000000000000001"
    source = f'import {{\n  to = unifi_x.a\n  id = "{stale}:{ZONE_IOT}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert _rewritten(plan) == source.replace(ZONE_IOT.encode(), _uuid("a1").encode())
    assert [
        (item.reason, item.owner, item.attribute_path, item.value, item.line)
        for item in plan.findings
    ] == [("unmapped_object_id", "unifi_x.a", ("id",), stale, 3)]
    span = plan.findings[0].span
    assert span is not None
    assert source[span.start : span.end] == stale.encode()


def test_only_an_indexed_import_block_id_is_an_import_id(tmp_path: Path) -> None:
    """Catches rewriting an id the import block does not take as its literal id."""
    source = (
        "import {\n  to = unifi_x.a\n  id = \"default\"\n"
        f'  extra {{\n    id = "{ZONE_IOT}"\n  }}\n}}\n\n'
        'import {\n  for_each = toset(["a"])\n  to = unifi_x.b[each.key]\n'
        f'  id = "{ZONE_IOT}"\n}}\n\n'
        f'import {{\n  to = unifi_x.c\n  id = upper("{ZONE_IOT}")\n}}\n'
    ).encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert [(item.reason, item.owner, item.attribute_path) for item in plan.findings] == [
        ("outside_resource_or_data", "import", ("extra", "id")),
        ("outside_resource_or_data", "import", ("id",)),
        ("outside_resource_or_data", "import", ("id",)),
    ]


def test_other_two_label_blocks_are_not_resources(tmp_path: Path) -> None:
    """Catches rewriting an id in an ephemeral block as if it were a resource attribute."""
    source = f'ephemeral "unifi_x" "a" {{\n  zone_id = "{ZONE_IOT}"\n}}\n'.encode()
    plan = plan_id_migration(
        _module(tmp_path, source), {ZONE_IOT: LiteralReplacement(_uuid("a1"))}
    )

    assert plan.candidates == ()
    assert [(item.reason, item.owner) for item in plan.findings] == [
        ("outside_resource_or_data", "ephemeral.unifi_x.a")
    ]


def test_import_ids_belong_to_the_import_block_in_their_own_file(tmp_path: Path) -> None:
    """Catches attributing an import id to a same-offset import block in another file."""
    for name, old_id in (("a", ZONE_IOT), ("b", ZONE_LAN)):
        (tmp_path / f"{name}.tf").write_bytes(
            f'import {{\n  to = unifi_x.{name}\n  id = "{old_id}"\n}}\n'.encode()
        )
    plan = plan_id_migration(
        index_effective_module(workdir=tmp_path),
        {ZONE_IOT: LiteralReplacement(_uuid("a1")), ZONE_LAN: LiteralReplacement(_uuid("a2"))},
    )

    assert [(str(item.source_path), item.owner) for item in plan.rewrites] == [
        ("a.tf", "unifi_x.a"),
        ("b.tf", "unifi_x.b"),
    ]


def test_json_comments_composites_and_owners_follow_terraform_json(tmp_path: Path) -> None:
    """Catches reading JSON comments as values or splitting ids outside import blocks."""
    document = {
        "data": {"unifi_y": {"b": {"zone": ZONE_IOT}}},
        "locals": {
            "deep": {"y": {"z": NET_WG}},
            "pairs": [f"default:{ZONE_IOT}"],
            "x": {"id": f"default:{ZONE_IOT}"},
        },
        "resource": {"unifi_x": {"a": {"//": ZONE_IOT, "zone": f"default:{ZONE_IOT}"}}},
    }
    module = _module(tmp_path, json.dumps(document).encode(), name="legacy.tf.json")
    plan = plan_id_migration(module, {ZONE_IOT: LiteralReplacement(_uuid("a1"))})

    assert [
        (item.reason, item.owner, item.attribute_path, item.value) for item in plan.findings
    ] == [
        ("json_source_read_only", "data.unifi_y.b", ("zone",), ZONE_IOT),
        ("unmapped_object_id", "locals", ("deep", "y", "z"), NET_WG),
    ]


def test_commit_installs_the_planned_candidates(tmp_path: Path) -> None:
    """Catches a commit that writes something other than the reviewed plan."""
    module = _fixture_module(tmp_path)
    plan = plan_id_migration(module, _FIXTURE_MAP)
    json_before = (tmp_path / "legacy.tf.json").read_bytes()

    with runtime_session(tmp_path) as session:
        commit_id_migration(session=session, plan=plan)

    assert (tmp_path / "main.tf").read_bytes() == (_FIXTURES / "after.tf").read_bytes()
    assert (tmp_path / "legacy.tf.json").read_bytes() == json_before


def test_commit_refuses_a_source_changed_after_planning(tmp_path: Path) -> None:
    """Catches overwriting an operator's edit made between plan and commit."""
    module = _fixture_module(tmp_path)
    plan = plan_id_migration(module, _FIXTURE_MAP)
    edited = (tmp_path / "main.tf").read_bytes() + b"# edited\n"
    (tmp_path / "main.tf").write_bytes(edited)

    with runtime_session(tmp_path) as session, pytest.raises(UbitofuError) as raised:
        commit_id_migration(session=session, plan=plan)

    # The public rendering stays generic; the cause is kept for debug logs.
    assert raised.value.args == ("transaction source identity is stale",)

    assert (tmp_path / "main.tf").read_bytes() == edited


def test_proposed_files_require_an_identity_matching_the_planned_source(
    tmp_path: Path,
) -> None:
    """Catches binding a candidate to an identity captured from different bytes."""
    plan = plan_id_migration(_fixture_module(tmp_path), _FIXTURE_MAP)
    stale = FileIdentity(PurePosixPath("main.tf"), 1, 2, 0o100644, 3, 4, 5, 6, "0" * 64)
    size = len((_FIXTURES / "before.tf").read_bytes())
    same_size = FileIdentity(PurePosixPath("main.tf"), 1, 2, 0o100644, 3, 4, size, 6, "0" * 64)

    for identities in ((stale,), (same_size,), ()):
        with pytest.raises(ValueError, match="^id migration source identity is stale$"):
            proposed_id_migration_files(plan, identities)


def test_empty_plan_commits_nothing(tmp_path: Path) -> None:
    """Catches opening a transaction when no source changes."""
    module = _module(tmp_path, b'resource "unifi_x" "a" {\n  name = "a"\n}\n')
    plan = plan_id_migration(module, {ZONE_IOT: LiteralReplacement(_uuid("a1"))})

    with runtime_session(tmp_path) as session:
        commit_id_migration(session=session, plan=plan)

    assert not (tmp_path / ".ubitofu" / "transactions").exists()


_MAPPED = (ZONE_IOT, ZONE_LAN, NET_IOT)
_PROPERTY_MAP: dict[str, IdReplacement] = {
    ZONE_IOT: LiteralReplacement(_uuid("a1")),
    ZONE_LAN: ReferenceReplacement("unifi_firewall_zone.lan.id"),
    NET_IOT: LiteralReplacement(_uuid("b1")),
}
_value = st.one_of(
    st.sampled_from(_MAPPED).map(lambda item: f'"{item}"'),
    st.sampled_from(_MAPPED).map(lambda item: f'"x{item}"'),
    st.sampled_from(_MAPPED).map(lambda item: f'"${{var.p}}{item}"'),
    st.just('"a20000000000000000000003"'),
    st.text(alphabet="abc -_", max_size=6).map(lambda item: f'"{item}"'),
    st.just("unifi_network.guest.id"),
)
_spacing = st.sampled_from([" ", "  ", "\t"])
_trailer = st.sampled_from(["", " # " + ZONE_IOT, " // note", " /* " + ZONE_LAN + " */"])
_newline = st.sampled_from(["\n", "\r\n"])


@st.composite
def _documents(draw: st.DrawFn) -> bytes:
    newline = draw(_newline)
    lines = ['resource "unifi_x" "a" {']
    for position in range(draw(st.integers(min_value=1, max_value=6))):
        if draw(st.booleans()):
            items = draw(st.lists(_value, max_size=4))
            separator = "," + draw(_spacing)
            expression = "[" + separator.join(items) + "]"
        else:
            expression = draw(_value)
        lines.append(f"  v{position}{draw(_spacing)}={draw(_spacing)}{expression}{draw(_trailer)}")
    lines.append("}")
    if draw(st.booleans()):
        # Only literal replacements may reach an import id.
        imported = draw(st.sampled_from((ZONE_IOT, NET_IOT)))
        lines.extend(["import {", "  to = unifi_x.a", f'  id = "default:{imported}"', "}"])
    return (newline.join(lines) + newline).encode()


@given(source=_documents())
def test_property_rewrite_is_idempotent_and_keeps_unselected_bytes(source: bytes) -> None:
    """Catches drift outside rewritten spans and a second run that finds more work."""
    module = reindex_module(
        ModuleIndex((), (), (), (), ()), ((PurePosixPath("main.tf"), source),)
    )
    plan = plan_id_migration(module, _PROPERTY_MAP)
    output = dict(plan.candidates).get(PurePosixPath("main.tf"), source)

    cursor = 0
    position = 0
    for item in plan.rewrites:
        kept = source[cursor : item.span.start]
        assert output[position : position + len(kept)] == kept
        position += len(kept)
        replacement = item.replacement.encode()
        assert output[position : position + len(replacement)] == replacement
        position += len(replacement)
        cursor = item.span.end
    assert output[position:] == source[cursor:]

    again = plan_id_migration(reindex_module(module, plan.candidates), _PROPERTY_MAP)
    assert again.rewrites == ()
    assert again.candidates == ()
