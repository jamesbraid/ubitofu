# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Tests for following a controller re-key, as Network 11 does to every object id."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest

from ubitofu.enumerator import ControllerObject
from ubitofu.errors import TofuExecutionError
from ubitofu.module_index import ModuleIndex, index_effective_module
from ubitofu.outcomes import decode_receipt, exit_code, render_human, render_json
from ubitofu.reconcile_model import ControllerRecord, StateDocument
from ubitofu.references import _block
from ubitofu.rekey import (
    STALE_ID_SUMMARY,
    IdMapping,
    LearnedId,
    Refusal,
    RekeyInputs,
    _at,
    _check_learned,
    _id_pairs,
    _unambiguous,
    collect_rekey_inputs,
    plan_rekey,
    refused_addresses,
    rekey_outcome,
)
from ubitofu.tofu_json import (
    PlanDiagnostic,
    parse_plan_diagnostics,
    parse_plan_document,
    parse_provider_schema,
    parse_state_document,
)
from ubitofu.values import FrozenObject, freeze_value

_FIXTURES = Path(__file__).parent / "fixtures"
_REKEY = _FIXTURES / "rekey"
_SCHEMA = parse_provider_schema(
    json.loads((_FIXTURES / "references" / "schema.json").read_text())
)
_POLICY = "unifi_firewall_policy.iot_to_lan"
_ZONES = "v2/api/site/{site}/firewall/zone"
OLD = {
    "zone_iot": "8169ea7e441ef29b358bdefa",
    "zone_lan": "8169ea7e441ef29b358bdefb",
    "zone_internal": "8169ea7e441ef29b358bdefc",
    "net_iot": "6a9d37ad3346f05e9f31f325",
    "policy": "6a9d37ad3346f05e9f31f3a0",
    "wlan": "6a9d37ad3346f05e9f31f3b0",
}
NEW = {
    "zone_iot": "0b8522ae-da64-4fb5-8181-3c328cc045c3",
    "zone_lan": "0b8522ae-da64-4fb5-8181-3c328cc045c4",
    "zone_internal": "0b8522ae-da64-4fb5-8181-3c328cc045c5",
    "net_iot": "5c2f0e1a-7b3d-4e8f-9a6b-1d2c3e4f5a60",
    "policy": "9e1d2c3b-4a5f-4e6d-8c7b-0a1b2c3d4e5f",
    "wlan": "7d6c5b4a-3e2f-4d1c-9b8a-7f6e5d4c3b2a",
}


def _json(name: str) -> object:
    return json.loads((_REKEY / name).read_text())


def _records(rows: object = None) -> tuple[ControllerRecord, ...]:
    data = _json("records.json") if rows is None else rows
    assert isinstance(data, list)
    records = []
    for resource_type, import_id, raw in data:
        frozen = freeze_value(raw)
        assert not isinstance(frozen, tuple | str | int | float | bool) and frozen is not None
        records.append(ControllerRecord(resource_type, import_id, frozen))
    return tuple(records)


def _objects() -> tuple[ControllerObject, ...]:
    data = _json("objects.json")
    assert isinstance(data, list)
    return tuple(
        ControllerObject(endpoint, tuple(types), object_id, name, "default")
        for endpoint, types, object_id, name in data
    )


def _module(tmp_path: Path, source: str = "before.tf") -> ModuleIndex:
    shutil.copy(_REKEY / source, tmp_path / "main.tf")
    return index_effective_module(workdir=tmp_path)


def _inputs(
    tmp_path: Path,
    *,
    source: str = "before.tf",
    state: str = "state.json",
    plan: str = "rehomed.plan.json",
    refused: tuple[str, ...] = (_POLICY,),
    records: tuple[ControllerRecord, ...] | None = None,
) -> RekeyInputs:
    return RekeyInputs(
        _module(tmp_path, source),
        parse_state_document(_json(state)),
        parse_plan_document(_json(plan)),
        refused,
        _records() if records is None else records,
        _objects(),
        _SCHEMA,
        "c" * 64,
    )


def _policy_record(object_id: str, **changes: object) -> list[object]:
    raw: dict[str, object] = {
        "_id": object_id,
        "name": "Block IoT to LAN",
        "action": "BLOCK",
        "index": 10000,
        "source": {"zone_id": NEW["zone_iot"], "matching_target": "ANY"},
        "destination": {"zone_id": NEW["zone_lan"], "matching_target": "ANY"},
    }
    raw.update(changes)
    return ["unifi_firewall_policy", object_id, raw]


def _without_policy_record() -> list[object]:
    rows = _json("records.json")
    assert isinstance(rows, list)
    return [row for row in rows if row[0] != "unifi_firewall_policy"]


def test_rehomed_and_refused_objects_migrate_to_the_golden_module(tmp_path: Path) -> None:
    """Catches the migration missing a mapping source, a rewrite, or any byte of layout."""
    preview = plan_rekey(_inputs(tmp_path))

    assert preview.mappings == (
        IdMapping(
            "data.unifi_firewall_zone.internal",
            OLD["zone_internal"],
            NEW["zone_internal"],
            "data_source",
        ),
        IdMapping(_POLICY, OLD["policy"], NEW["policy"], "natural_key"),
        IdMapping("unifi_firewall_zone.iot", OLD["zone_iot"], NEW["zone_iot"], "drift"),
        IdMapping("unifi_firewall_zone.lan", OLD["zone_lan"], NEW["zone_lan"], "drift"),
        IdMapping("unifi_network.iot", OLD["net_iot"], NEW["net_iot"], "drift"),
        IdMapping("unifi_wlan.iot", OLD["wlan"], NEW["wlan"], "drift"),
    )
    assert preview.refusals == (
        Refusal(_POLICY, "refused", OLD["policy"], "matched", NEW["policy"]),
    )
    assert preview.deferred == ()
    assert not preview.blocked
    assert preview.candidates == (
        (PurePosixPath("main.tf"), (_REKEY / "after.tf").read_bytes()),
    )
    assert preview.steps == (
        ("tofu", "state", "rm", _POLICY),
        ("tofu", "import", _POLICY, NEW["policy"]),
        ("tofu", "apply", "-refresh-only"),
        ("tofu", "plan"),
    )
    assert preview.migration is not None
    assert set(preview.migration.rewrites) == {item.rewrite for item in preview.rewrites}
    assert preview.migration.findings == preview.left
    assert preview.migration.not_found == ()


def test_every_rewrite_and_left_literal_names_its_reason(tmp_path: Path) -> None:
    """Catches a cycle edge left stale, or a literal kept without saying why."""
    preview = plan_rekey(_inputs(tmp_path))

    rows = [
        (
            item.rewrite.line,
            item.rewrite.kind,
            item.rewrite.owner,
            item.rewrite.attribute_path,
            item.rewrite.replacement,
            item.reason,
        )
        for item in preview.rewrites
    ]
    assert rows == [
        (5, "import_id", "unifi_firewall_zone.iot", ("id",), NEW["zone_iot"], None),
        (10, "import_id", "unifi_firewall_zone.lan", ("id",), NEW["zone_lan"], None),
        (15, "import_id", "unifi_network.iot", ("id",), NEW["net_iot"], None),
        (20, "import_id", _POLICY, ("id",), NEW["policy"], None),
        (25, "import_id", "unifi_wlan.iot", ("id",), NEW["wlan"], None),
        (34, "reference", "unifi_firewall_zone.iot", ("network_ids", 0),
         "unifi_network.iot.id", None),
        # The network's zone is the backlink of the zone's networks, so the
        # cycle breaks there and the id is rewritten in place.
        (45, "literal", "unifi_network.iot", ("firewall_zone_id",), NEW["zone_iot"],
         "reference_cycle"),
        (53, "reference", _POLICY, ("source", "zone_id"), "unifi_firewall_zone.iot.id", None),
        (58, "reference", _POLICY, ("destination", "zone_id"),
         "unifi_firewall_zone.lan.id", None),
        (65, "reference", "unifi_wlan.iot", ("network_id",), "unifi_network.iot.id", None),
    ]
    assert [
        (finding.line, finding.owner, finding.attribute_path, finding.value, finding.reason)
        for finding in preview.left
    ] == [
        # The wlan's user group id matches nothing enumerated, but the wlan
        # reads it back, so it is live, not stale.
        (70, "locals", ("internal_zone",), OLD["zone_internal"], "outside_resource_or_data"),
    ]


def test_an_address_without_a_block_keeps_a_literal_it_cannot_reference(
    tmp_path: Path,
) -> None:
    """Catches a reference to an address the module does not declare."""
    source = (_REKEY / "before.tf").read_text().replace(
        'resource "unifi_wlan" "iot"', 'resource "unifi_wlan" "other"'
    ).replace("to = unifi_network.iot", "to = unifi_network.gone").replace(
        'resource "unifi_network" "iot"', 'resource "unifi_network" "gone"'
    )
    inputs = _inputs(tmp_path)
    (tmp_path / "main.tf").write_text(source)
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    preview = plan_rekey(inputs)

    reasons = {
        (item.rewrite.line, item.rewrite.kind): item.reason for item in preview.rewrites
    }
    # unifi_network.iot is not declared, so its id is written in place, and
    # its import block, now for unifi_network.gone, takes the new id too.
    assert reasons[(15, "import_id")] is None
    assert reasons[(34, "literal")] == "not_referenceable"
    assert reasons[(65, "literal")] == "not_referenceable"


def test_running_again_after_the_steps_finds_nothing_to_do(tmp_path: Path) -> None:
    """Catches a migration that keeps finding work once state and HCL agree."""
    preview = plan_rekey(
        _inputs(
            tmp_path,
            source="after.tf",
            state="migrated.state.json",
            plan="migrated.plan.json",
            refused=(),
        )
    )

    assert preview.mappings == ()
    assert preview.refusals == ()
    assert preview.candidates == ()
    assert preview.steps == ()
    assert not preview.blocked
    # Only the literal nothing can rewrite is still reported.
    assert [finding.value for finding in preview.left] == [OLD["zone_internal"]]
    # The refreshed state alone vouches for the ids in the import blocks.
    unenumerated = plan_rekey(
        replace(
            _inputs(tmp_path, source="after.tf", state="migrated.state.json",
                    plan="migrated.plan.json", refused=(), records=()),
            objects=(),
        )
    )
    assert unenumerated.left == preview.left


def test_running_again_before_the_steps_rewrites_nothing_and_repeats_them(
    tmp_path: Path,
) -> None:
    """Catches the written module looking unmigrated while state still lags."""
    preview = plan_rekey(_inputs(tmp_path, source="after.tf"))

    assert len(preview.mappings) == 6
    assert preview.candidates == ()
    assert preview.rewrites == ()
    assert preview.steps[0] == ("tofu", "state", "rm", _POLICY)


def test_two_candidates_for_one_refused_policy_block_without_a_guess(tmp_path: Path) -> None:
    """Catches matching a refused object to whichever record came first."""
    rows = [*_without_policy_record(), _policy_record(NEW["policy"]),
            _policy_record("9e1d2c3b-4a5f-4e6d-8c7b-0a1b2c3d4e60")]

    preview = plan_rekey(_inputs(tmp_path, records=_records(rows)))

    assert preview.refusals == (Refusal(_POLICY, "refused", OLD["policy"], "ambiguous"),)
    assert _POLICY not in {mapping.address for mapping in preview.mappings}
    assert preview.blocked
    assert preview.steps == ()
    outcome = rekey_outcome(preview, written=False)
    assert outcome.blocked and exit_code(outcome) == 3
    assert [(item.reason_code, item.address) for item in outcome.items if item.severity ==
            "blocking"] == [
        ("controller_id_change_ambiguous", _POLICY),
        ("rekey_blocked", None),
    ]


def test_two_refused_objects_sharing_a_key_block_together(tmp_path: Path) -> None:
    """Catches one record being handed to two addresses."""
    state = _json("state.json")
    assert isinstance(state, dict)
    resources = state["values"]["root_module"]["resources"]
    [policy] = [row for row in resources if row["address"] == _POLICY]
    twin = json.loads(json.dumps(policy))
    twin.update(address="unifi_firewall_policy.twin", name="twin")
    twin["values"]["id"] = "6a9d37ad3346f05e9f31f3a1"
    resources.append(twin)
    inputs = replace(
        _inputs(tmp_path, refused=(_POLICY, "unifi_firewall_policy.twin")),
        state=parse_state_document(state),
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status) for item in preview.refusals] == [
        (_POLICY, "ambiguous"),
        ("unifi_firewall_policy.twin", "ambiguous"),
    ]
    assert preview.blocked


@pytest.mark.parametrize(
    ("change", "status"),
    [
        ({"name": "Block IoT to WAN"}, "no_candidate"),
        ({"index": 10001}, "no_candidate"),
        ({"source": {"zone_id": NEW["zone_lan"]}}, "no_candidate"),
        ({"destination": {"zone_id": NEW["zone_iot"]}}, "no_candidate"),
    ],
)
def test_a_policy_matches_only_on_name_zones_and_index_together(
    tmp_path: Path, change: dict[str, object], status: str
) -> None:
    """Catches the weak name-only key pairing a policy with its neighbour."""
    rows = [*_without_policy_record(), _policy_record(NEW["policy"], **change)]

    preview = plan_rekey(_inputs(tmp_path, records=_records(rows)))

    assert preview.refusals == (Refusal(_POLICY, "refused", OLD["policy"], status),)
    assert preview.blocked


def _unknown_zones_plan() -> dict[str, object]:
    """The re-keyed site with no zone drift, so no address maps the old zone ids."""
    plan = _json("rehomed.plan.json")
    assert isinstance(plan, dict)
    del plan["resource_drift"]
    plan["prior_state"] = _json("state.json")
    plan["resource_changes"] = [
        {**change, "change": {**change["change"], "before": row["values"],
                              "after": row["values"]}}
        for change in plan["resource_changes"]
        for row in plan["prior_state"]["values"]["root_module"]["resources"]
        if row["address"] == change["address"]
    ]
    return plan


def test_a_refused_policy_between_unknown_zones_matches_on_name_and_index(
    tmp_path: Path,
) -> None:
    """Catches a policy whose zones nobody maps blocking when the rest of its key is unique."""
    inputs = replace(_inputs(tmp_path), plan=parse_plan_document(_unknown_zones_plan()))

    preview = plan_rekey(inputs)

    assert preview.refusals == (
        Refusal(_POLICY, "refused", OLD["policy"], "matched", NEW["policy"]),
    )
    # The match teaches the zones' new ids, from the policy's own state and record.
    assert [
        (row.address, row.attribute_path, row.old_id, row.new_id, row.conflict)
        for row in preview.learned
    ] == [
        (_POLICY, ("source", "zone_id"), OLD["zone_iot"], NEW["zone_iot"], False),
        (_POLICY, ("destination", "zone_id"), OLD["zone_lan"], NEW["zone_lan"], False),
    ]


def test_a_policy_with_an_unknown_zone_and_a_twin_on_name_and_index_cannot_be_keyed(
    tmp_path: Path,
) -> None:
    """Catches a policy key built from a zone id nothing maps."""
    twin = _policy_record("9e1d2c3b-4a5f-4e6d-8c7b-0a1b2c3d4e60",
                          destination={"zone_id": NEW["zone_internal"]})
    inputs = replace(
        _inputs(tmp_path, records=_records([*_json("records.json"), twin])),  # type: ignore[misc]
        plan=parse_plan_document(_unknown_zones_plan()),
    )

    preview = plan_rekey(inputs)

    assert preview.refusals == (
        Refusal(_POLICY, "refused", OLD["policy"], "unmapped_zone"),
    )
    assert preview.learned == ()
    assert preview.blocked


def _vanished_policy_plan() -> dict[str, object]:
    """The migrated site after the controller deleted and recreated the policy.

    The refresh loses the old object, so the drift entry deletes it and the
    plan creates it again.
    """
    plan = _json("migrated.plan.json")
    assert isinstance(plan, dict)
    resources = plan["prior_state"]["values"]["root_module"]["resources"]
    [row] = [item for item in resources if item["address"] == _POLICY]
    resources.remove(row)
    [change] = [item for item in plan["resource_changes"] if item["address"] == _POLICY]
    change["change"].update(actions=["create"], before=None, before_identity=None)
    plan["resource_drift"] = [
        {**change, "change": {**change["change"], "actions": ["delete"],
                              "before": row["values"], "after": None,
                              "before_identity": {"id": NEW["policy"]},
                              "after_identity": None}}
    ]
    return plan


_RECREATED = "9e1d2c3b-4a5f-4e6d-8c7b-0a1b2c3d4e60"


def test_a_recreated_policy_between_unchanged_zones_matches_by_their_ids(
    tmp_path: Path,
) -> None:
    """Catches a vanished object never matching when its zones kept their ids."""
    records = [*_without_policy_record(), _policy_record(_RECREATED)]
    inputs = replace(
        _inputs(tmp_path, source="after.tf", state="migrated.state.json", refused=(),
                records=_records(records)),
        plan=parse_plan_document(_vanished_policy_plan()),
    )

    preview = plan_rekey(inputs)

    assert preview.refusals == (
        Refusal(_POLICY, "vanished", NEW["policy"], "matched", _RECREATED),
    )
    assert preview.mappings == (IdMapping(_POLICY, NEW["policy"], _RECREATED, "natural_key"),)
    assert preview.candidates == (
        (
            PurePosixPath("main.tf"),
            (_REKEY / "after.tf").read_bytes().replace(
                NEW["policy"].encode(), _RECREATED.encode()
            ),
        ),
    )
    assert preview.steps[:2] == (
        ("tofu", "state", "rm", _POLICY),
        ("tofu", "import", _POLICY, _RECREATED),
    )
    assert not preview.blocked


def test_a_vanished_object_with_no_replacement_is_left_to_reconcile(tmp_path: Path) -> None:
    """Catches an ordinary controller deletion blocking the whole migration."""
    inputs = replace(
        _inputs(tmp_path, source="after.tf", state="migrated.state.json", refused=(),
                records=_records(_without_policy_record())),
        plan=parse_plan_document(_vanished_policy_plan()),
    )

    preview = plan_rekey(inputs)

    assert preview.refusals == (Refusal(_POLICY, "vanished", NEW["policy"], "no_candidate"),)
    assert not preview.blocked
    assert preview.steps == ()
    outcome = rekey_outcome(preview, written=False)
    # The import block still names the deleted object, which nothing knows now.
    assert [(item.reason_code, item.severity) for item in outcome.items] == [
        ("object_id_left_literal", "warning"),
        ("object_id_left_literal", "warning"),
        ("object_id_vanished", "warning"),
    ]
    assert outcome.items[-1].address == _POLICY
    assert exit_code(outcome) == 0


def test_the_receipt_lists_every_mapping_rewrite_literal_and_step(tmp_path: Path) -> None:
    """Catches the receipt dropping what the operator needs to finish by hand."""
    preview = plan_rekey(_inputs(tmp_path))

    outcome = rekey_outcome(preview, written=False)

    assert outcome.command == "rekey"
    assert outcome.changed and not outcome.blocked and exit_code(outcome) == 0
    assert [
        (item.reason_code, item.severity, item.address, item.source_path)
        for item in outcome.items
    ] == [
        ("object_id_left_literal", "warning", None, "main.tf"),
        ("object_id_matched", "warning", _POLICY, None),
        ("object_id_rehomed", "info", "data.unifi_firewall_zone.internal", None),
        ("object_id_rehomed", "info", "unifi_firewall_zone.iot", None),
        ("object_id_rehomed", "info", "unifi_firewall_zone.lan", None),
        ("object_id_rehomed", "info", "unifi_network.iot", None),
        ("object_id_rehomed", "info", "unifi_wlan.iot", None),
    ]
    payload = json.loads(render_json(outcome))["outcome"]["payload"]
    assert payload["changed_paths"] == ["main.tf"]
    assert payload["candidate_digests"] == [
        ["main.tf", hashlib.sha256((_REKEY / "after.tf").read_bytes()).hexdigest()]
    ]
    assert payload["mappings"][1] == {
        "address": _POLICY,
        "old_id": OLD["policy"],
        "new_id": NEW["policy"],
        "source": "natural_key",
    }
    assert payload["refused"] == [
        {
            "address": _POLICY,
            "origin": "refused",
            "old_id": OLD["policy"],
            "status": "matched",
            "import_id": NEW["policy"],
        }
    ]
    assert payload["rewrites"][6] == {
        "source_path": "main.tf",
        "line": 45,
        "kind": "literal",
        "owner": "unifi_network.iot",
        "old_id": OLD["zone_iot"],
        "replacement": NEW["zone_iot"],
        "reason": "reference_cycle",
    }
    assert payload["learned"] == []
    assert payload["literals"][0] == {
        "source_path": "main.tf",
        "line": 70,
        "owner": "locals",
        "attribute_path": "internal_zone",
        "value": OLD["zone_internal"],
        "reason": "outside_resource_or_data",
    }
    assert payload["deferred"] == []
    assert payload["steps"] == [
        ["tofu", "state", "rm", _POLICY],
        ["tofu", "import", _POLICY, NEW["policy"]],
        ["tofu", "apply", "-refresh-only"],
        ["tofu", "plan"],
    ]
    assert payload["written"] is False
    assert decode_receipt(render_json(outcome)).outcome == outcome


def test_the_human_receipt_reads_as_an_operator_checklist(tmp_path: Path) -> None:
    """Catches the dry run hiding a step or naming it ambiguously."""
    preview = plan_rekey(_inputs(tmp_path))

    dry = render_human(rekey_outcome(preview, written=False))
    wet = render_human(rekey_outcome(preview, written=True))

    assert dry.splitlines()[8:] == [
        "Id mappings:",
        f"  data.unifi_firewall_zone.internal {OLD['zone_internal']} -> "
        f"{NEW['zone_internal']} (data_source)",
        f"  {_POLICY} {OLD['policy']} -> {NEW['policy']} (natural_key)",
        f"  unifi_firewall_zone.iot {OLD['zone_iot']} -> {NEW['zone_iot']} (drift)",
        f"  unifi_firewall_zone.lan {OLD['zone_lan']} -> {NEW['zone_lan']} (drift)",
        f"  unifi_network.iot {OLD['net_iot']} -> {NEW['net_iot']} (drift)",
        f"  unifi_wlan.iot {OLD['wlan']} -> {NEW['wlan']} (drift)",
        "Refused or replaced objects:",
        f"  {_POLICY} {OLD['policy']} matched (refused)",
        "Rewrites:",
        f"  main.tf:5 import_id {OLD['zone_iot']} -> {NEW['zone_iot']}",
        f"  main.tf:10 import_id {OLD['zone_lan']} -> {NEW['zone_lan']}",
        f"  main.tf:15 import_id {OLD['net_iot']} -> {NEW['net_iot']}",
        f"  main.tf:20 import_id {OLD['policy']} -> {NEW['policy']}",
        f"  main.tf:25 import_id {OLD['wlan']} -> {NEW['wlan']}",
        f"  main.tf:34 reference {OLD['net_iot']} -> unifi_network.iot.id",
        f"  main.tf:45 literal {OLD['zone_iot']} -> {NEW['zone_iot']} (reference_cycle)",
        f"  main.tf:53 reference {OLD['zone_iot']} -> unifi_firewall_zone.iot.id",
        f"  main.tf:58 reference {OLD['zone_lan']} -> unifi_firewall_zone.lan.id",
        f"  main.tf:65 reference {OLD['net_iot']} -> unifi_network.iot.id",
        "Left literal:",
        f"  main.tf:70 locals internal_zone {OLD['zone_internal']} (outside_resource_or_data)",
        "Run again with --write, then run, in order:",
        f"  tofu state rm {_POLICY}",
        f"  tofu import {_POLICY} {NEW['policy']}",
        "  tofu apply -refresh-only",
        "  tofu plan",
        "The last plan must report no changes.",
        "Changed paths:",
        "  main.tf",
    ]
    assert "Then run, in order:" in wet.splitlines()
    assert "Run again with --write, then run, in order:" not in wet


def test_an_idle_site_reports_no_change(tmp_path: Path) -> None:
    """Catches an empty migration rendering an empty, itemless receipt."""
    inputs = _inputs(tmp_path, state="migrated.state.json", plan="migrated.plan.json", refused=())
    (tmp_path / "main.tf").write_text('resource "unifi_firewall_zone" "lan" {\n  name = "LAN"\n}\n')
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    outcome = rekey_outcome(plan_rekey(inputs), written=False)

    assert [item.reason_code for item in outcome.items] == ["no_change"]
    assert not outcome.changed
    assert render_human(outcome) == "id migration complete\ninfo no_change: no managed change\n"


def _resources(document: object) -> list[dict[str, object]]:
    assert isinstance(document, dict)
    root = document["prior_state"] if "prior_state" in document else document
    return root["values"]["root_module"]["resources"]  # type: ignore[no-any-return]


def _row(rows: list[dict[str, object]], address: str) -> dict[str, object]:
    [row] = [item for item in rows if item["address"] == address]
    return row


def test_one_old_id_moving_two_ways_blocks_every_rewrite(tmp_path: Path) -> None:
    """Catches two addresses claiming one object and the last one winning."""
    state = _json("state.json")
    plan = _json("rehomed.plan.json")
    assert isinstance(plan, dict)
    for drift in plan["resource_drift"]:
        if drift["address"] == "unifi_firewall_zone.lan":
            drift["change"]["before"]["id"] = OLD["zone_iot"]
    _row(_resources(state), "unifi_firewall_zone.lan")["values"]["id"] = OLD["zone_iot"]  # type: ignore[index]
    inputs = replace(
        _inputs(tmp_path),
        state=parse_state_document(state),
        plan=parse_plan_document(plan),
    )

    preview = plan_rekey(inputs)

    assert preview.invalid and preview.blocked
    assert preview.candidates == () and preview.rewrites == () and preview.steps == ()
    outcome = rekey_outcome(preview, written=False)
    assert ("rekey_blocked", None) in [
        (item.reason_code, item.address) for item in outcome.items
    ]


def test_a_rewrite_the_id_planner_rejects_blocks_instead_of_failing(tmp_path: Path) -> None:
    """Catches an unsafe map, such as a new id another import already owns, escaping."""
    source = (_REKEY / "before.tf").read_text() + (
        f'\nimport {{\n  to = unifi_firewall_zone.other\n  id = "{NEW["zone_iot"]}"\n}}\n\n'
        'resource "unifi_firewall_zone" "other" {\n  name = "Other"\n}\n'
    )
    inputs = _inputs(tmp_path)
    (tmp_path / "main.tf").write_text(source)

    preview = plan_rekey(replace(inputs, module=index_effective_module(workdir=tmp_path)))

    assert preview.invalid and preview.blocked and preview.migration is None


def test_a_mapped_id_in_json_hcl_blocks_because_json_is_read_only(tmp_path: Path) -> None:
    """Catches a JSON source keeping a stale id while the receipt reads clean."""
    inputs = _inputs(tmp_path)
    (tmp_path / "legacy.tf.json").write_text(
        json.dumps(
            {"resource": {"unifi_network": {"legacy": {"firewall_zone_id": OLD["zone_lan"]}}}}
        )
    )

    preview = plan_rekey(replace(inputs, module=index_effective_module(workdir=tmp_path)))

    assert preview.blocked and not preview.invalid
    assert (preview.left[0].reason, preview.left[0].source_path) == (
        "json_source_read_only",
        PurePosixPath("legacy.tf.json"),
    )
    outcome = rekey_outcome(preview, written=False)
    assert [
        (item.reason_code, item.source_path)
        for item in outcome.items
        if item.severity == "blocking"
    ] == [("json_source_read_only", "legacy.tf.json"), ("rekey_blocked", None)]
    assert outcome.items[0].address == "unifi_network.legacy"


def _drop(plan: object, address: str, state: object) -> None:
    """Leave *address* out of *plan*, as planning around a refusal does."""
    assert isinstance(plan, dict)
    plan["resource_changes"] = [
        change for change in plan["resource_changes"] if change["address"] != address
    ]
    plan["resource_drift"] = [
        change for change in plan["resource_drift"] if change["address"] != address
    ]
    rows = _resources(plan)
    rows[rows.index(_row(rows, address))] = _row(_resources(state), address)


def test_objects_planned_around_a_refusal_are_named_as_deferred(tmp_path: Path) -> None:
    """Catches a dependent of a refused object silently missing its own drift."""
    plan = _json("rehomed.plan.json")
    _drop(plan, "unifi_wlan.iot", _json("state.json"))

    preview = plan_rekey(replace(_inputs(tmp_path), plan=parse_plan_document(plan)))

    assert preview.deferred == ("unifi_wlan.iot",)
    assert "unifi_wlan.iot" not in {mapping.address for mapping in preview.mappings}
    outcome = rekey_outcome(preview, written=False)
    assert ("object_id_deferred", "unifi_wlan.iot") in [
        (item.reason_code, item.address) for item in outcome.items
    ]
    assert "Not planned until the refused objects are imported again:\n  unifi_wlan.iot\n" in (
        render_human(outcome)
    )


@pytest.mark.parametrize("refused", ["unifi_firewall_policy.absent", "unifi_unknown.thing"])
def test_a_refused_address_without_a_state_id_or_key_cannot_match(
    tmp_path: Path, refused: str
) -> None:
    """Catches keying an object from a value state never held."""
    preview = plan_rekey(_inputs(tmp_path, refused=(refused, _POLICY)))

    assert Refusal(refused, "refused", None, "incomplete_key") in preview.refusals
    assert Refusal(_POLICY, "refused", OLD["policy"], "matched", NEW["policy"]) in (
        preview.refusals
    )
    assert preview.blocked
    outcome = rekey_outcome(preview, written=False)
    assert ("controller_id_change_ambiguous", refused) in [
        (item.reason_code, item.address) for item in outcome.items
    ]
    assert ("object_id_matched", _POLICY) in [
        (item.reason_code, item.address) for item in outcome.items
    ]


def test_a_refused_type_without_a_natural_key_cannot_match(tmp_path: Path) -> None:
    """Catches a type the manifest cannot name being matched on nothing."""
    state = _json("state.json")
    _resources(state).append(
        {
            "address": "unifi_unknown.thing",
            "mode": "managed",
            "type": "unifi_unknown",
            "name": "thing",
            "provider_name": "registry.terraform.io/jamesbraid/unifi",
            "schema_version": 0,
            "values": {"id": "6a9d37ad3346f05e9f31f3e0", "name": "thing"},
            "sensitive_values": {},
        }
    )
    plan = _json("rehomed.plan.json")
    _drop(plan, "unifi_firewall_zone.lan", state)
    inputs = replace(
        _inputs(tmp_path, refused=("unifi_unknown.thing", "unifi_firewall_zone.lan")),
        state=parse_state_document(state),
        plan=parse_plan_document(plan),
    )

    preview = plan_rekey(inputs)

    # The unkeyed object does not stop the zone refused after it.
    assert preview.refusals == (
        Refusal("unifi_firewall_zone.lan", "refused", OLD["zone_lan"], "matched",
                NEW["zone_lan"]),
        Refusal("unifi_unknown.thing", "refused", "6a9d37ad3346f05e9f31f3e0", "incomplete_key"),
    )


def test_a_refused_object_whose_state_key_is_empty_cannot_match(tmp_path: Path) -> None:
    """Catches an empty name pairing with a record whose name is also empty."""
    state = _json("state.json")
    _row(_resources(state), _POLICY)["values"]["name"] = ""  # type: ignore[index]
    rows = [*_without_policy_record(), _policy_record(NEW["policy"], name="")]
    inputs = replace(_inputs(tmp_path, records=_records(rows)), state=parse_state_document(state))

    preview = plan_rekey(inputs)

    assert preview.refusals == (Refusal(_POLICY, "refused", OLD["policy"], "incomplete_key"),)


def test_only_unclaimed_object_records_with_a_whole_key_are_candidates(
    tmp_path: Path,
) -> None:
    """Catches a refused object matching a record another address already holds."""
    state = _json("state.json")
    _resources(state).append(
        {
            "address": "unifi_firewall_zone.spare",
            "mode": "managed",
            "type": "unifi_firewall_zone",
            "name": "spare",
            "provider_name": "registry.terraform.io/jamesbraid/unifi",
            "schema_version": 0,
            "values": {"id": "8169ea7e441ef29b358bdeff", "name": "IoT", "network_ids": []},
            "sensitive_values": {},
        }
    )
    rows = [
        *_json("records.json"),  # type: ignore[misc]
        # A singleton keyed by site name has no object id, and a record with
        # no name has no key.
        ["unifi_firewall_zone", "default", {"name": "IoT"}],
        ["unifi_firewall_zone", "0b8522ae-da64-4fb5-8181-3c328cc04600", {"name": None}],
    ]
    inputs = replace(
        _inputs(tmp_path, refused=(_POLICY, "unifi_firewall_zone.spare"), records=_records(rows)),
        state=parse_state_document(state),
    )

    preview = plan_rekey(inputs)

    # The only IoT zone record is the one unifi_firewall_zone.iot re-homed to.
    assert Refusal(
        "unifi_firewall_zone.spare", "refused", "8169ea7e441ef29b358bdeff", "no_candidate"
    ) in preview.refusals


def test_a_matched_zone_maps_the_zone_of_a_refused_policy(tmp_path: Path) -> None:
    """Catches policies being keyed before the zones they name are matched."""
    plan = _json("rehomed.plan.json")
    _drop(plan, "unifi_firewall_zone.lan", _json("state.json"))
    inputs = replace(
        _inputs(tmp_path, refused=(_POLICY, "unifi_firewall_zone.lan")),
        plan=parse_plan_document(plan),
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status) for item in preview.refusals] == [
        (_POLICY, "matched"),
        ("unifi_firewall_zone.lan", "matched"),
    ]
    assert (
        IdMapping("unifi_firewall_zone.lan", OLD["zone_lan"], NEW["zone_lan"], "natural_key")
        in preview.mappings
    )
    assert preview.candidates == (
        (PurePosixPath("main.tf"), (_REKEY / "after.tf").read_bytes()),
    )


def test_only_object_ids_of_rekeyable_types_are_mapped(tmp_path: Path) -> None:
    """Catches a MAC-keyed type, an unknown type or a non-id value becoming a mapping."""
    plan = _json("migrated.plan.json")
    state = _json("migrated.state.json")
    assert isinstance(plan, dict)
    extra = [
        ("unifi_client", "laptop", "02:00:00:00:00:01", "02:00:00:00:00:02"),
        ("unifi_client", "phone", "6a9d37ad3346f05e9f31f3d3", "6a9d37ad3346f05e9f31f3d4"),
        ("unifi_unknown", "thing", "6a9d37ad3346f05e9f31f3d0", "6a9d37ad3346f05e9f31f3d1"),
        ("unifi_network", "named", "lan", "6a9d37ad3346f05e9f31f3d2"),
        ("unifi_network", "lost", "6a9d37ad3346f05e9f31f3d5", "wan"),
    ]
    drift = plan.setdefault("resource_drift", [])
    for resource_type, name, old_id, new_id in extra:
        row = {
            "address": f"{resource_type}.{name}",
            "mode": "managed",
            "type": resource_type,
            "name": name,
            "provider_name": "registry.terraform.io/jamesbraid/unifi",
        }
        stored = {**row, "schema_version": 0, "sensitive_values": {}}
        _resources(state).append({**stored, "values": {"id": old_id}})
        _resources(plan).append({**stored, "values": {"id": new_id}})
        plan["resource_changes"].append(
            {**row, "change": {"actions": ["no-op"], "before": {"id": new_id},
                               "after": {"id": new_id}, "after_unknown": {}}}
        )
        drift.append(
            {**row, "change": {"actions": ["update"], "before": {"id": old_id},
                               "after": {"id": new_id}, "after_unknown": {}}}
        )
    inputs = replace(
        _inputs(tmp_path, source="after.tf", refused=()),
        state=parse_state_document(state),
        plan=parse_plan_document(plan),
    )

    assert plan_rekey(inputs).mappings == ()


# What `tofu state pull` printed for state.json's resources. Its policy,
# network and WLAN are stored under schema version 0, behind the version 1 the
# provider now serves, so `tofu show -json` would refuse to render them.
_PULLED = _json("state.pull.json")


def _runner(
    tmp_path: Path,
    plans: list[tuple[int, tuple[PlanDiagnostic, ...]]],
    state: object = _PULLED,
) -> tuple[list[tuple[str, object]], SimpleNamespace]:
    calls: list[tuple[str, object]] = []

    def plan_diagnostics(
        *, out: Path, exclude: tuple[str, ...] = ()
    ) -> tuple[int, tuple[PlanDiagnostic, ...]]:
        calls.append(("plan", exclude))
        assert not out.exists()
        out.write_text("partial")
        return plans.pop(0)

    def show_json(path: Path) -> object:
        calls.append(("show", path))
        return _json("rehomed.plan.json")

    return calls, SimpleNamespace(
        plan_path=tmp_path / "private.tfplan",
        plan_diagnostics=plan_diagnostics,
        pull_state=lambda: state,
        show_json=show_json,
        providers_schema=lambda: json.loads(
            (_FIXTURES / "references" / "schema.json").read_text()
        ),
    )


_CONTROLLER = object()


def _enumerated(monkeypatch: pytest.MonkeyPatch) -> None:
    import ubitofu.rekey as rekey

    monkeypatch.setattr(
        rekey,
        "enumerate_controller",
        lambda controller, capture_records: SimpleNamespace(
            records=list(reversed(_records())),
            objects=list(_objects()),
            covered_resource_types=["unifi_firewall_zone"],
        )
        if capture_records is True and controller is _CONTROLLER
        else None,
    )


def test_collection_plans_again_around_the_refused_addresses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches a refused object stopping the drift of everything else."""
    _enumerated(monkeypatch)
    module_dir = tmp_path / "module"
    module_dir.mkdir()
    shutil.copy(_REKEY / "before.tf", module_dir / "main.tf")
    calls, runner = _runner(
        tmp_path, [(1, (PlanDiagnostic(STALE_ID_SUMMARY, _POLICY),)), (2, ())]
    )

    inputs = collect_rekey_inputs(controller=_CONTROLLER, runner=runner, workdir=module_dir)  # type: ignore[arg-type]

    assert calls == [("plan", ()), ("plan", (_POLICY,)), ("show", tmp_path / "private.tfplan")]
    assert inputs.refused == (_POLICY,)
    assert {item.source_path for item in inputs.module.resources} == {PurePosixPath("main.tf")}
    assert inputs.records == tuple(
        sorted(_records(), key=lambda item: (item.resource_type, item.import_id))
    )
    assert inputs.objects == _objects()
    # Everything show -json would have said, except the sensitivity masks
    # raw state does not hold and rekey never reads.
    shown = parse_state_document(_json("state.json"))
    assert inputs.state == replace(shown, sensitive_values=())
    assert inputs.plan == parse_plan_document(_json("rehomed.plan.json"))
    assert inputs.schema == _SCHEMA
    assert len(inputs.controller_digest) == 64
    assert plan_rekey(inputs).candidates == (
        (PurePosixPath("main.tf"), (_REKEY / "after.tf").read_bytes()),
    )


def test_collection_without_a_refusal_plans_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches a clean plan being planned twice, or an empty state failing to parse."""
    _enumerated(monkeypatch)
    calls, runner = _runner(tmp_path, [(2, ())], state=None)

    inputs = collect_rekey_inputs(controller=_CONTROLLER, runner=runner, workdir=tmp_path)  # type: ignore[arg-type]

    assert [call[0] for call in calls] == ["plan", "show"]
    assert inputs.refused == ()
    assert inputs.state == StateDocument(())


def test_collection_fails_when_the_second_plan_still_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches a plan that fails for another reason being read as complete."""
    _enumerated(monkeypatch)
    _, runner = _runner(
        tmp_path, [(1, (PlanDiagnostic(STALE_ID_SUMMARY, _POLICY),)), (1, ())]
    )

    with pytest.raises(TofuExecutionError) as caught:
        collect_rekey_inputs(controller=_CONTROLLER, runner=runner, workdir=tmp_path)  # type: ignore[arg-type]
    assert (caught.value.command, caught.value.exit_code, caught.value.reason) == (
        "plan",
        1,
        "plan reported errors",
    )


def test_collection_needs_a_runtime_owned_plan_path(tmp_path: Path) -> None:
    """Catches the plan being written anywhere but the private run directory."""
    runner = SimpleNamespace(plan_path=None)

    with pytest.raises(ValueError, match="^id migration plan path is not runtime-owned$"):
        collect_rekey_inputs(controller=_CONTROLLER, runner=runner, workdir=tmp_path)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "diagnostics",
    [
        (),
        (PlanDiagnostic("Invalid reference", "unifi_wlan.iot"),),
        (PlanDiagnostic(STALE_ID_SUMMARY, None),),
        (PlanDiagnostic(STALE_ID_SUMMARY, _POLICY), PlanDiagnostic("Provider crashed", None)),
    ],
)
def test_only_stale_id_errors_with_an_address_are_refusals(
    diagnostics: tuple[PlanDiagnostic, ...],
) -> None:
    """Catches an unrelated plan failure being treated as a refused object."""
    with pytest.raises(TofuExecutionError) as caught:
        refused_addresses(diagnostics)
    assert (caught.value.command, caught.value.exit_code, caught.value.reason) == (
        "plan",
        1,
        "plan reported errors",
    )


def test_refused_addresses_are_unique_and_sorted() -> None:
    """Catches a doubled diagnostic producing a doubled exclusion."""
    diagnostics = tuple(
        PlanDiagnostic(STALE_ID_SUMMARY, address)
        for address in ("unifi_wlan.b", "unifi_firewall_zone.a", "unifi_wlan.b")
    )

    assert refused_addresses(diagnostics) == ("unifi_firewall_zone.a", "unifi_wlan.b")


def test_the_refused_plan_stream_names_the_refused_address() -> None:
    """Catches the diagnostics reader missing the address the provider names."""
    diagnostics = parse_plan_diagnostics((_REKEY / "refused.plan.jsonl").read_text())

    assert diagnostics == (PlanDiagnostic(STALE_ID_SUMMARY, _POLICY),)
    assert refused_addresses(diagnostics) == (_POLICY,)


def test_every_refusal_in_one_group_is_matched(tmp_path: Path) -> None:
    """Catches matching stopping after the first refused object of a kind."""
    plan = _json("rehomed.plan.json")
    state = _json("state.json")
    _drop(plan, "unifi_firewall_zone.lan", state)
    _drop(plan, "unifi_network.iot", state)
    inputs = replace(
        _inputs(tmp_path, refused=("unifi_firewall_zone.lan", "unifi_network.iot")),
        plan=parse_plan_document(plan),
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status) for item in preview.refusals] == [
        ("unifi_firewall_zone.lan", "matched"),
        ("unifi_network.iot", "matched"),
    ]


def test_a_record_an_unchanged_address_holds_is_no_candidate(tmp_path: Path) -> None:
    """Catches a refused object taking the record another address still manages."""
    state = _json("migrated.state.json")
    _resources(state).append(
        {
            "address": "unifi_firewall_zone.spare",
            "mode": "managed",
            "type": "unifi_firewall_zone",
            "name": "spare",
            "provider_name": "registry.terraform.io/jamesbraid/unifi",
            "schema_version": 0,
            "values": {"id": "8169ea7e441ef29b358bdeff", "name": "LAN", "network_ids": []},
            "sensitive_values": {},
        }
    )
    inputs = replace(
        _inputs(tmp_path, source="after.tf", plan="migrated.plan.json",
                refused=("unifi_firewall_zone.spare",)),
        state=parse_state_document(state),
    )

    preview = plan_rekey(inputs)

    assert preview.refusals == (
        Refusal("unifi_firewall_zone.spare", "refused", "8169ea7e441ef29b358bdeff",
                "no_candidate"),
    )


_NETWORK = "5c2f0e1a-7b3d-4e8f-9a6b-1d2c3e4f5a61"
_PEER = "5c2f0e1a-7b3d-4e8f-9a6b-1d2c3e4f5a62"


def test_a_composite_import_id_maps_its_last_part_and_imports_whole(tmp_path: Path) -> None:
    """Catches a WireGuard peer mapped to its network, or imported by half its id."""
    state = _json("migrated.state.json")
    _resources(state).append(
        {
            "address": "unifi_wireguard_peer.laptop",
            "mode": "managed",
            "type": "unifi_wireguard_peer",
            "name": "laptop",
            "provider_name": "registry.terraform.io/jamesbraid/unifi",
            "schema_version": 0,
            "values": {"id": "6a9d37ad3346f05e9f31f3f0", "name": "laptop",
                       "network_id": "6a9d37ad3346f05e9f31f3f1"},
            "sensitive_values": {},
        }
    )
    peer = ["unifi_wireguard_peer", f"{_NETWORK}:{_PEER}",
            {"_id": _PEER, "name": "laptop", "network_id": _NETWORK}]
    # The wlan's user group shares nothing with the peer but its id format;
    # a part of any composite import id is a live id.
    group = ["unifi_wireguard_peer", f"6a9d37ad3346f05e9f31f3c0:{_PEER}",
             {"_id": _PEER, "name": None}]
    inputs = replace(
        _inputs(tmp_path, source="after.tf", plan="migrated.plan.json",
                refused=("unifi_wireguard_peer.laptop",),
                records=_records([*_json("records.json"), peer, group])),  # type: ignore[misc]
        state=parse_state_document(state),
    )

    preview = plan_rekey(inputs)

    assert preview.refusals == (
        Refusal("unifi_wireguard_peer.laptop", "refused", "6a9d37ad3346f05e9f31f3f0",
                "matched", f"{_NETWORK}:{_PEER}"),
    )
    assert preview.mappings == (
        IdMapping("unifi_wireguard_peer.laptop", "6a9d37ad3346f05e9f31f3f0", _PEER,
                  "natural_key"),
    )
    assert preview.steps[1] == ("tofu", "import", "unifi_wireguard_peer.laptop",
                                f"{_NETWORK}:{_PEER}")
    assert "6a9d37ad3346f05e9f31f3c0" not in {finding.value for finding in preview.left}


# The shape of a real Network 11 site: built-in zones nobody manages, named in
# committed HCL only as literal ids, and refused policies that name them.
_SITE_OLD = {
    "lan": "8169ea7e441ef29b358bde01",
    "external": "8169ea7e441ef29b358bde02",
    "vpn": "8169ea7e441ef29b358bde03",
    "hotspot": "8169ea7e441ef29b358bde04",
    "established": "6a9d37ad3346f05e9f31f401",
    "established_2": "6a9d37ad3346f05e9f31f402",
    "hotspot_block": "6a9d37ad3346f05e9f31f403",
    "guest_block": "6a9d37ad3346f05e9f31f404",
    "wg": "6a9d37ad3346f05e9f31f405",
    "peer": "6a9d37ad3346f05e9f31f406",
    "peer_2": "6a9d37ad3346f05e9f31f407",
}
_SITE_NEW = {
    name: f"1c0ffee0-0000-4000-8000-{index:012x}" for index, name in enumerate(_SITE_OLD, 1)
}
_PROVIDER = "registry.terraform.io/jamesbraid/unifi"
_ZONE_NAMES = {"lan": "LAN", "external": "External", "vpn": "Vpn", "hotspot": "Hotspot"}
# Two policies share a name and an index and differ only by destination zone.
_SITE_POLICIES = {
    "established": ("allow established", "lan", "external", 2000),
    "established_2": ("allow established", "lan", "vpn", 2000),
    "hotspot_block": ("block hotspot", "hotspot", "external", 3000),
}


def _state_row(address: str, values: dict[str, object]) -> dict[str, object]:
    resource_type, name = address.split(".")[-2:]
    return {
        "address": address,
        "mode": "data" if address.startswith("data.") else "managed",
        "type": resource_type,
        "name": name,
        "provider_name": _PROVIDER,
        "schema_version": 0,
        "sensitive_values": {},
        "values": values,
    }


def _zone_ref(zone: str, ids: dict[str, str]) -> str:
    return "unifi_firewall_zone.lan.id" if zone == "lan" else f'"{ids[zone]}"'


def _policy_values(key: str, ids: dict[str, str]) -> dict[str, object]:
    name, source, destination, index = _SITE_POLICIES[key]
    return {
        "id": ids[key], "name": name, "action": "ALLOW", "index": index, "site": "default",
        "source": {"zone_id": ids[source], "matching_target": "ANY"},
        "destination": {"zone_id": ids[destination], "matching_target": "ANY"},
    }


def _policy_block(key: str) -> str:
    name, source, destination, _ = _SITE_POLICIES[key]
    return (
        f'import {{\n  to = unifi_firewall_policy.{key}\n  id = "{_SITE_OLD[key]}"\n}}\n\n'
        f'resource "unifi_firewall_policy" "{key}" {{\n'
        f'  name   = "{name}"\n  action = "ALLOW"\n\n'
        f"  source = {{\n    zone_id         = {_zone_ref(source, _SITE_OLD)}\n"
        '    matching_target = "ANY"\n  }\n\n'
        f"  destination = {{\n    zone_id         = {_zone_ref(destination, _SITE_OLD)}\n"
        '    matching_target = "ANY"\n  }\n}\n'
    )


def _site(
    tmp_path: Path,
    *,
    hcl: str,
    before: dict[str, dict[str, object]],
    after: dict[str, dict[str, object]],
    refused: tuple[str, ...],
    records: list[list[object]],
) -> RekeyInputs:
    """Inputs for one re-keyed site, from each address's values before and after.

    An address missing from *after* was refused; one whose values changed
    drifted, the way the provider reports a re-home.
    """
    (tmp_path / "main.tf").write_text(hcl)
    header = {"format_version": "1.0", "terraform_version": "1.12.0"}
    state = {**header, "values": {"root_module": {"resources": [
        _state_row(address, values) for address, values in sorted(before.items())
    ]}}}
    changes = [
        {
            "address": address,
            "mode": "managed",
            "type": address.split(".")[0],
            "name": address.split(".")[1],
            "provider_name": _PROVIDER,
            "change": {
                "actions": ["update" if drift else "no-op"],
                "before": before[address] if drift else values,
                "after": values,
                "after_unknown": {},
                "before_sensitive": {},
                "after_sensitive": {},
            },
        }
        for drift in (False, True)
        for address, values in sorted(after.items())
        # A refresh reads a data source in place, with no change of its own.
        if not address.startswith("data.") and (not drift or before[address] != values)
    ]
    plan = {
        **header,
        "format_version": "1.2",
        "errored": False,
        "timestamp": "2026-01-01T00:00:00Z",
        "prior_state": {**header, "values": {"root_module": {"resources": [
            _state_row(address, values) for address, values in sorted(after.items())
        ]}}},
        "resource_changes": [change for change in changes
                             if change["change"]["actions"] == ["no-op"]],
        "resource_drift": [change for change in changes
                           if change["change"]["actions"] == ["update"]],
    }
    zones = "v2/api/site/{site}/firewall/zone"
    return RekeyInputs(
        index_effective_module(workdir=tmp_path),
        parse_state_document(state),
        parse_plan_document(plan),
        refused,
        _records(records),
        tuple(
            ControllerObject(zones, ("unifi_firewall_zone",), _SITE_NEW[zone], name, "default")
            for zone, name in _ZONE_NAMES.items()
        ),
        _SCHEMA,
        "c" * 64,
    )


def _zone_site(
    tmp_path: Path,
    policies: tuple[str, ...] = tuple(_SITE_POLICIES),
    *,
    record_changes: dict[str, dict[str, object]] | None = None,
) -> RekeyInputs:
    zone = "unifi_firewall_zone.lan"
    hcl = (
        f'import {{\n  to = {zone}\n  id = "{_SITE_OLD["lan"]}"\n}}\n\n'
        'resource "unifi_firewall_zone" "lan" {\n  name = "LAN"\n}\n'
    ) + "".join("\n" + _policy_block(key) for key in policies)
    addresses = {key: f"unifi_firewall_policy.{key}" for key in policies}
    zone_values = {"name": "LAN", "network_ids": [], "site": "default"}
    records: list[list[object]] = []
    for key in policies:
        raw = {**_policy_values(key, _SITE_NEW), **(record_changes or {}).get(key, {})}
        raw["_id"] = raw.pop("id")
        records.append(["unifi_firewall_policy", _SITE_NEW[key], raw])
    return _site(
        tmp_path,
        hcl=hcl,
        before={
            zone: {**zone_values, "id": _SITE_OLD["lan"]},
            **{address: _policy_values(key, _SITE_OLD) for key, address in addresses.items()},
        },
        after={zone: {**zone_values, "id": _SITE_NEW["lan"]}},
        refused=tuple(sorted(addresses.values())),
        records=[
            ["unifi_firewall_zone", _SITE_NEW["lan"], {"_id": _SITE_NEW["lan"], "name": "LAN"}],
            *records,
        ],
    )


def _learned_rows(preview: object) -> list[tuple[str, tuple[str | int, ...], str, str, bool]]:
    return [
        (row.address, row.attribute_path, row.old_id, row.new_id, row.conflict)
        for row in preview.learned  # type: ignore[attr-defined]
    ]


def test_built_in_zones_are_learned_from_the_policies_that_name_them(tmp_path: Path) -> None:
    """Catches a policy between built-in zones blocking because no address maps them.

    The two "allow established" policies share a name and an index, so only
    their destination zones tell them apart, and nothing maps either zone at
    first. The hotspot policy's unique name matches it alone, and its zones
    teach External's new id; that completes the first established policy's
    key, and the second takes the record left over, teaching Vpn's.
    """
    preview = plan_rekey(_zone_site(tmp_path))

    assert [(item.address, item.status, item.import_id) for item in preview.refusals] == [
        ("unifi_firewall_policy.established", "matched", _SITE_NEW["established"]),
        ("unifi_firewall_policy.established_2", "matched", _SITE_NEW["established_2"]),
        ("unifi_firewall_policy.hotspot_block", "matched", _SITE_NEW["hotspot_block"]),
    ]
    destination = ("destination", "zone_id")
    # The LAN zone's move is already its drift's, so it is not learned again.
    assert _learned_rows(preview) == [
        ("unifi_firewall_policy.established", destination,
         _SITE_OLD["external"], _SITE_NEW["external"], False),
        ("unifi_firewall_policy.hotspot_block", destination,
         _SITE_OLD["external"], _SITE_NEW["external"], False),
        ("unifi_firewall_policy.established_2", destination,
         _SITE_OLD["vpn"], _SITE_NEW["vpn"], False),
        ("unifi_firewall_policy.hotspot_block", ("source", "zone_id"),
         _SITE_OLD["hotspot"], _SITE_NEW["hotspot"], False),
    ]
    assert not preview.blocked
    [(path, candidate)] = preview.candidates
    text = candidate.decode()
    # Each built-in zone becomes a lookup by name, appended once.
    assert path == PurePosixPath("main.tf")
    for zone in ("external", "vpn", "hotspot"):
        assert _SITE_OLD[zone] not in text
        assert text.count(f'data "unifi_firewall_zone" "{zone}" {{') == 1
        assert f'zone_id         = data.unifi_firewall_zone.{zone}.id' in text
    assert 'name = "External"' in text and 'site = "default"' in text
    assert preview.left == ()


def test_the_receipt_shows_each_learned_zone_and_the_policy_it_came_from(
    tmp_path: Path,
) -> None:
    """Catches the receipt hiding where a learned id came from."""
    outcome = rekey_outcome(plan_rekey(_zone_site(tmp_path)), written=False)

    assert [
        (item.address, item.attribute_paths)
        for item in outcome.items
        if item.reason_code == "object_id_learned" and item.severity == "info"
    ] == [
        ("unifi_firewall_policy.established", (("destination", "zone_id"),)),
        ("unifi_firewall_policy.established_2", (("destination", "zone_id"),)),
        ("unifi_firewall_policy.hotspot_block", (("destination", "zone_id"),)),
        ("unifi_firewall_policy.hotspot_block", (("source", "zone_id"),)),
    ]
    payload = json.loads(render_json(outcome))["outcome"]["payload"]
    assert payload["learned"][3] == {
        "source": "unifi_firewall_policy.hotspot_block.source.zone_id",
        "old_id": _SITE_OLD["hotspot"],
        "new_id": _SITE_NEW["hotspot"],
        "reason": None,
    }
    lines = render_human(outcome).splitlines()
    start = lines.index("Learned from attributes:")
    assert lines[start + 4] == (
        f"  unifi_firewall_policy.hotspot_block.source.zone_id {_SITE_OLD['hotspot']} -> "
        f"{_SITE_NEW['hotspot']}"
    )
    assert decode_receipt(render_json(outcome)).outcome == outcome


def test_same_named_policies_without_a_policy_to_learn_from_block(tmp_path: Path) -> None:
    """Catches two policies told apart by a zone nothing maps being matched by guess."""
    preview = plan_rekey(_zone_site(tmp_path, ("established", "established_2")))

    assert [(item.address, item.status) for item in preview.refusals] == [
        ("unifi_firewall_policy.established", "unmapped_zone"),
        ("unifi_firewall_policy.established_2", "unmapped_zone"),
    ]
    assert preview.learned == ()
    assert preview.blocked


def test_one_old_zone_learned_two_ways_blocks(tmp_path: Path) -> None:
    """Catches a contradiction between two policies settled by whichever came last."""
    _SITE_POLICIES["guest_block"] = ("block guest", "hotspot", "external", 4000)
    try:
        inputs = _zone_site(
            tmp_path,
            ("hotspot_block", "guest_block"),
            record_changes={"guest_block": {"destination": {
                "zone_id": _SITE_NEW["vpn"], "matching_target": "ANY"}}},
        )
    finally:
        del _SITE_POLICIES["guest_block"]

    preview = plan_rekey(inputs)

    destination = ("destination", "zone_id")
    assert [row for row in _learned_rows(preview) if row[1] == destination] == [
        ("unifi_firewall_policy.guest_block", destination,
         _SITE_OLD["external"], _SITE_NEW["vpn"], True),
        ("unifi_firewall_policy.hotspot_block", destination,
         _SITE_OLD["external"], _SITE_NEW["external"], True),
    ]
    assert preview.blocked
    assert preview.steps == ()
    # Neither answer is written.
    assert all(item.rewrite.old_id != _SITE_OLD["external"] for item in preview.rewrites)
    outcome = rekey_outcome(preview, written=False)
    assert [(item.reason_code, item.address) for item in outcome.items
            if item.severity == "blocking"] == [
        ("object_id_learn_conflict", "unifi_firewall_policy.guest_block"),
        ("object_id_learn_conflict", "unifi_firewall_policy.hotspot_block"),
        ("rekey_blocked", None),
    ]
    assert exit_code(outcome) == 3
    payload = json.loads(render_json(outcome))["outcome"]["payload"]
    assert sorted(
        (row["source"], row["reason"]) for row in payload["learned"]
        if row["source"].endswith("destination.zone_id")
    ) == [
        ("unifi_firewall_policy.guest_block.destination.zone_id", "conflict"),
        ("unifi_firewall_policy.hotspot_block.destination.zone_id", "conflict"),
    ]


def _peer_site(
    tmp_path: Path, peers: dict[str, tuple[str, str | None]], records: list[list[object]]
) -> RekeyInputs:
    """A re-homed WireGuard server and refused peers, each named and keyed as given."""
    network = "unifi_network.wg"
    hcl = (
        f'import {{\n  to = {network}\n  id = "{_SITE_OLD["wg"]}"\n}}\n\n'
        'resource "unifi_network" "wg" {\n  name = "wg"\n}\n'
    )
    before: dict[str, dict[str, object]] = {
        network: {"id": _SITE_OLD["wg"], "name": "wg", "site": "default"},
    }
    for key, (name, public_key) in peers.items():
        hcl += (
            f'\nimport {{\n  to = unifi_wireguard_peer.{key}\n'
            f'  id = "{_SITE_OLD["wg"]}:{_SITE_OLD[key]}"\n}}\n\n'
            f'resource "unifi_wireguard_peer" "{key}" {{\n  name       = "{name}"\n'
            f"  network_id = unifi_network.wg.id\n}}\n"
        )
        before[f"unifi_wireguard_peer.{key}"] = {
            "id": _SITE_OLD[key], "name": name, "network_id": _SITE_OLD["wg"],
            "public_key": public_key, "site": "default",
        }
    return _site(
        tmp_path,
        hcl=hcl,
        before=before,
        after={network: {"id": _SITE_NEW["wg"], "name": "wg", "site": "default"}},
        refused=tuple(f"unifi_wireguard_peer.{key}" for key in peers),
        records=[["unifi_network", _SITE_NEW["wg"], {"_id": _SITE_NEW["wg"], "name": "wg"}],
                 *records],
    )


def _peer_record(server: str, peer: str, name: str, public_key: str | None) -> list[object]:
    return ["unifi_wireguard_peer", f"{server}:{peer}",
            {"_id": peer, "name": name, "network_id": server, "public_key": public_key}]


_OTHER_SERVER = "1c0ffee0-0000-4000-8000-0000000000ff"
_OTHER_PEER = "1c0ffee0-0000-4000-8000-0000000000fe"


def test_same_named_wireguard_peers_match_by_public_key_under_their_server(
    tmp_path: Path,
) -> None:
    """Catches two "roamer" peers blocking, or swapping, on their shared name."""
    inputs = _peer_site(
        tmp_path,
        {"peer": ("roamer", "KEY-A="), "peer_2": ("roamer", "KEY-B=")},
        [
            _peer_record(_SITE_NEW["wg"], _SITE_NEW["peer_2"], "roamer", "KEY-B="),
            _peer_record(_SITE_NEW["wg"], _SITE_NEW["peer"], "roamer", "KEY-A="),
            # The same key on another server is another peer.
            _peer_record(_OTHER_SERVER, _OTHER_PEER, "roamer", "KEY-A="),
        ],
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status, item.import_id) for item in preview.refusals] == [
        ("unifi_wireguard_peer.peer", "matched", f"{_SITE_NEW['wg']}:{_SITE_NEW['peer']}"),
        ("unifi_wireguard_peer.peer_2", "matched",
         f"{_SITE_NEW['wg']}:{_SITE_NEW['peer_2']}"),
    ]
    assert not preview.blocked
    assert preview.steps[2:4] == (
        ("tofu", "import", "unifi_wireguard_peer.peer",
         f"{_SITE_NEW['wg']}:{_SITE_NEW['peer']}"),
        ("tofu", "import", "unifi_wireguard_peer.peer_2",
         f"{_SITE_NEW['wg']}:{_SITE_NEW['peer_2']}"),
    )


def test_a_wireguard_peer_whose_server_maps_nowhere_cannot_be_keyed(tmp_path: Path) -> None:
    """Catches a peer key built from a server id nothing maps."""
    inputs = _peer_site(
        tmp_path,
        {"peer": ("roamer", "KEY-A=")},
        [_peer_record(_SITE_NEW["wg"], _SITE_NEW["peer"], "roamer", "KEY-A="),
         _peer_record(_OTHER_SERVER, _OTHER_PEER, "roamer", "KEY-A=")],
    )
    inputs = replace(inputs, plan=replace(
        inputs.plan, previous_run_state=inputs.plan.refreshed_state))

    preview = plan_rekey(inputs)

    assert [(item.address, item.status) for item in preview.refusals] == [
        ("unifi_wireguard_peer.peer", "unmapped_server"),
    ]
    assert preview.blocked


@pytest.mark.parametrize(
    ("second", "status"),
    [("other", "matched"), ("roamer", "ambiguous")],
)
def test_a_wireguard_peer_stored_without_a_key_falls_back_to_its_name(
    tmp_path: Path, second: str, status: str
) -> None:
    """Catches a keyless peer never matching, or matching a namesake by guess."""
    inputs = _peer_site(
        tmp_path,
        {"peer": ("roamer", None)},
        [_peer_record(_SITE_NEW["wg"], _SITE_NEW["peer"], "roamer", "KEY-A="),
         _peer_record(_SITE_NEW["wg"], _SITE_NEW["peer_2"], second, "KEY-B=")],
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status) for item in preview.refusals] == [
        ("unifi_wireguard_peer.peer", status),
    ]


def test_a_reference_the_refresh_moved_teaches_an_unmanaged_id(tmp_path: Path) -> None:
    """Catches a wlan's default user group, which nothing manages, left stale."""
    old_group, new_group = "6a9d37ad3346f05e9f31f3c0", "7d6c5b4a-3e2f-4d1c-9b8a-7f6e5d4c3b2b"
    plan = _json("rehomed.plan.json")
    for row in _resources(plan):
        if row["address"] == "unifi_wlan.iot":
            row["values"]["user_group_id"] = new_group  # type: ignore[index]
    assert isinstance(plan, dict)
    for change in (*plan["resource_changes"], *plan["resource_drift"]):
        if change["address"] == "unifi_wlan.iot":
            change["change"]["after"]["user_group_id"] = new_group
            if change in plan["resource_changes"]:
                change["change"]["before"]["user_group_id"] = new_group
    group = ["unifi_client_qos_rate", new_group, {"_id": new_group, "name": "Default"}]
    inputs = replace(
        _inputs(tmp_path, records=_records([*_json("records.json"), group])),  # type: ignore[misc]
        plan=parse_plan_document(plan),
    )

    preview = plan_rekey(inputs)

    assert _learned_rows(preview) == [
        ("unifi_wlan.iot", ("user_group_id",), old_group, new_group, False),
    ]
    # No served lookup finds a user group by name here, so the id is written.
    [rewrite] = [item for item in preview.rewrites if item.rewrite.old_id == old_group]
    assert (rewrite.rewrite.kind, rewrite.rewrite.replacement, rewrite.reason) == (
        "literal", new_group, "no_data_source")
    assert old_group not in {finding.value for finding in preview.left}


def test_an_id_shaped_value_that_names_no_object_is_neither_learned_nor_stale(
    tmp_path: Path,
) -> None:
    """Catches a dynamic DNS login that looks like a UUID treated as an object id."""
    login, changed = "3f1e2d3c-4b5a-4968-8776-655443322110", "3f1e2d3c-4b5a-4968-8776-655443322111"
    address = "unifi_dynamic_dns.home"
    values = {"id": _SITE_OLD["established"], "host_name": "home.example.test", "login": login}
    hcl = f'resource "unifi_dynamic_dns" "home" {{\n  login = "{login}"\n}}\n'

    def site(after_login: str) -> RekeyInputs:
        return _site(tmp_path, hcl=hcl, before={address: values},
                     after={address: {**values, "login": after_login}}, refused=(),
                     records=[])

    # The controller reads the login back: a live value, not a stale id.
    assert plan_rekey(site(login)).left == ()
    # A login the account changed is no re-key, and the old one is reported.
    preview = plan_rekey(site(changed))
    assert preview.learned == ()
    assert [(finding.owner, finding.value, finding.reason) for finding in preview.left] == [
        (address, login, "unmapped_object_id"),
    ]


def _block_of(resource_type: str) -> Mapping[str, object]:
    return _block(dict(_SCHEMA.resources)[resource_type])


def _frozen(value: dict[str, object]) -> FrozenObject:
    frozen = freeze_value(value)
    assert isinstance(frozen, FrozenObject)
    return frozen


_A, _B, _C = "8169ea7e441ef29b358bde0a", "8169ea7e441ef29b358bde0b", "8169ea7e441ef29b358bde0c"
_NA, _NB, _NC = (f"2c0ffee0-0000-4000-8000-00000000000{tail}" for tail in "abc")


@pytest.mark.parametrize(
    ("before", "after", "known", "pairs"),
    [
        # A list that kept its length pairs element by element, in order.
        ({"source": {"network_ids": [_A, _B]}}, {"source": {"network_ids": [_NA, _NB]}}, {},
         [(("source", "network_ids", 0), _A, _NA), (("source", "network_ids", 1), _B, _NB)]),
        # One that changed length says nothing about which element became which.
        ({"source": {"network_ids": [_A]}}, {"source": {"network_ids": [_NA, _C]}}, {}, []),
        # A scalar pairs with its own attribute, and only a writable one.
        ({"source": {"zone_id": _A}, "id": _B}, {"source": {"zone_id": _NA}, "id": _NB}, {},
         [(("source", "zone_id"), _A, _NA)]),
        ({"source": {"zone_id": _A}}, {"destination": {"zone_id": _NA}}, {}, []),
        ({"source": {"zone_id": _A}}, {"source": {"zone_id": [_NA]}}, {}, []),
        ({"source": {"network_ids": [_A]}}, {"source": {"network_ids": _NA}}, {}, []),
        ({"source": {"network_ids": [{"id": _A}]}},
         {"source": {"network_ids": [{"id": _NA}]}}, {}, []),
        # A list the refresh no longer holds pairs nothing, and stops nothing after it.
        ({"source": {"network_ids": [_A]}}, {"source": {}}, {}, []),
        ({"source": {"network_ids": [_A], "zone_id": _B}}, {"source": {"zone_id": _NB}}, {},
         [(("source", "zone_id"), _B, _NB)]),
        ({"source": {"network_ids": [_A], "zone_id": _B}},
         {"source": {"network_ids": [_NA, _C], "zone_id": _NB}}, {},
         [(("source", "zone_id"), _B, _NB)]),
        ({"source": {"network_ids": [_A], "zone_id": _B}},
         {"source": {"network_ids": [_NA], "zone_id": _NB}}, {},
         [(("source", "network_ids", 0), _A, _NA), (("source", "zone_id"), _B, _NB)]),
    ],
)
def test_a_policy_pairs_each_reference_attribute_it_held_before_and_after(
    before: dict[str, object],
    after: dict[str, object],
    known: dict[str, str],
    pairs: list[tuple[tuple[str | int, ...], str, str]],
) -> None:
    """Catches a pair drawn from the wrong attribute, element or order."""
    assert _id_pairs(
        _block_of("unifi_firewall_policy"), _frozen(before), _frozen(after), known
    ) == pairs


@pytest.mark.parametrize(
    ("before", "after", "known", "pairs"),
    [
        # A set has no order: only the one element left on each side pairs.
        ([_A, _C], [_C, _NA], {}, [(("ap_group_ids", 1), _A, _NA)]),
        ([_A, _B], [_NA, _NB], {}, []),
        ([_A, _B], [_NB, _NA], {_B: _NB}, [(("ap_group_ids", 1), _A, _NA)]),
        ([_A], [_NA, _NB], {}, []),
        ([_A, _B], [_NA], {}, []),
    ],
)
def test_a_set_pairs_only_by_elimination(
    before: list[str], after: list[str], known: dict[str, str],
    pairs: list[tuple[tuple[str | int, ...], str, str]],
) -> None:
    """Catches two moved members of a set paired in whatever order they came."""
    assert _id_pairs(
        _block_of("unifi_wlan"),
        _frozen({"ap_group_ids": before}),
        _frozen({"ap_group_ids": after}),
        known,
    ) == pairs


def test_one_new_zone_learned_from_two_old_ids_blocks(tmp_path: Path) -> None:
    """Catches two old zones collapsing onto one new zone without a conflict."""
    # The guest policy held Vpn as its source, but its record now names Hotspot,
    # the zone the hotspot policy's source moved to.
    _SITE_POLICIES["guest_block"] = ("block guest", "vpn", "external", 4000)
    try:
        inputs = _zone_site(
            tmp_path,
            ("hotspot_block", "guest_block"),
            record_changes={"guest_block": {"source": {
                "zone_id": _SITE_NEW["hotspot"], "matching_target": "ANY"}}},
        )
    finally:
        del _SITE_POLICIES["guest_block"]

    preview = plan_rekey(inputs)

    source = ("source", "zone_id")
    assert sorted(row for row in _learned_rows(preview) if row[1] == source) == [
        ("unifi_firewall_policy.guest_block", source,
         _SITE_OLD["vpn"], _SITE_NEW["hotspot"], True),
        ("unifi_firewall_policy.hotspot_block", source,
         _SITE_OLD["hotspot"], _SITE_NEW["hotspot"], True),
    ]
    assert preview.blocked
    assert all(item.rewrite.replacement != _SITE_NEW["hotspot"] for item in preview.rewrites)


def test_a_learned_lookup_reuses_a_data_block_the_module_already_has(tmp_path: Path) -> None:
    """Catches a second lookup appended for a zone the module already finds by name."""
    inputs = _zone_site(tmp_path)
    existing = 'data "unifi_firewall_zone" "edge" {\n  name = "External"\n  site = "default"\n}\n'
    main = tmp_path / "main.tf"
    main.write_text(main.read_text() + "\n" + existing)
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    preview = plan_rekey(inputs)

    [(_, candidate)] = preview.candidates
    text = candidate.decode()
    assert 'data "unifi_firewall_zone" "external"' not in text
    assert text.count('name = "External"') == 1
    assert "zone_id         = data.unifi_firewall_zone.edge.id" in text
    assert _SITE_OLD["external"] not in text


def test_a_learned_lookup_goes_to_the_active_source_that_names_the_zone(
    tmp_path: Path,
) -> None:
    """Catches a lookup appended to a shadowed source, or to one that never names the zone."""
    inputs = _zone_site(tmp_path)
    # extra.tofu shadows extra.tf, so the stale id in extra.tf is never read.
    (tmp_path / "extra.tf").write_text(f'locals {{\n  shadowed = "{_SITE_OLD["vpn"]}"\n}}\n')
    (tmp_path / "extra.tofu").write_text('locals {\n  unrelated = "zone-one"\n}\n')
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    preview = plan_rekey(inputs)

    assert [path for path, _ in preview.candidates] == [PurePosixPath("main.tf")]
    [(_, candidate)] = preview.candidates
    assert candidate.decode().count('data "unifi_firewall_zone" "vpn" {') == 1


def test_an_import_block_for_a_learned_id_takes_the_new_id(tmp_path: Path) -> None:
    """Catches an import of an unmanaged zone failing the whole migration."""
    inputs = _zone_site(tmp_path)
    pending = (
        f'\nimport {{\n  to = unifi_firewall_zone.vpn\n  id = "{_SITE_OLD["vpn"]}"\n}}\n\n'
        'resource "unifi_firewall_zone" "vpn" {\n  name = "Vpn"\n}\n'
    )
    main = tmp_path / "main.tf"
    main.write_text(main.read_text() + pending)
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    preview = plan_rekey(inputs)

    assert not preview.invalid
    [rewrite] = [
        item.rewrite for item in preview.rewrites
        if item.rewrite.kind == "import_id" and item.rewrite.owner == "unifi_firewall_zone.vpn"
    ]
    assert (rewrite.old_id, rewrite.replacement) == (_SITE_OLD["vpn"], _SITE_NEW["vpn"])


def test_a_blocked_rewrite_still_reports_what_was_learned(tmp_path: Path) -> None:
    """Catches an invalid migration dropping the ids it learned from its receipt."""
    inputs = _zone_site(tmp_path)
    clash = (
        f'\nimport {{\n  to = unifi_firewall_zone.other\n  id = "{_SITE_NEW["lan"]}"\n}}\n\n'
        'resource "unifi_firewall_zone" "other" {\n  name = "Other"\n}\n'
    )
    main = tmp_path / "main.tf"
    main.write_text(main.read_text() + clash)
    inputs = replace(inputs, module=index_effective_module(workdir=tmp_path))

    preview = plan_rekey(inputs)

    assert preview.invalid and preview.blocked
    assert [row[3] for row in _learned_rows(preview)] == [
        _SITE_NEW["external"], _SITE_NEW["external"], _SITE_NEW["vpn"], _SITE_NEW["hotspot"],
    ]
    outcome = rekey_outcome(preview, written=False)
    assert [item.reason_code for item in outcome.items].count("object_id_learned") == 4


_SERVER = "1c0ffee0-0000-4000-8000-0000000000a0"
_SERVER_2 = "1c0ffee0-0000-4000-8000-0000000000a1"
_PEER_NEW = "1c0ffee0-0000-4000-8000-0000000000b0"
_PEER_NEW_2 = "1c0ffee0-0000-4000-8000-0000000000b1"


def _unmanaged_server_peers(
    tmp_path: Path, peers: dict[str, str], records: list[list[object]]
) -> RekeyInputs:
    """Refused peers under servers no address manages, each stored with the server given."""
    hcl = ""
    before: dict[str, dict[str, object]] = {}
    for key, server in peers.items():
        hcl += (
            f'import {{\n  to = unifi_wireguard_peer.{key}\n'
            f'  id = "{server}:{_SITE_OLD[key]}"\n}}\n\n'
            f'resource "unifi_wireguard_peer" "{key}" {{\n  name       = "peer-a"\n'
            f'  network_id = "{server}"\n}}\n\n'
        )
        before[f"unifi_wireguard_peer.{key}"] = {
            "id": _SITE_OLD[key], "name": "peer-a", "network_id": server,
            "public_key": "placeholder-key-a=", "site": "default",
        }
    return _site(tmp_path, hcl=hcl, before=before, after={},
                 refused=tuple(f"unifi_wireguard_peer.{key}" for key in peers), records=records)


def test_a_peer_takes_its_server_only_from_a_composite_import_id(tmp_path: Path) -> None:
    """Catches a peer's server read from a bare id, from the record body, or not at all.

    The server kept its id and nothing manages it, so only the composite
    import id of its peer's record says the controller still holds it.
    """
    inputs = _unmanaged_server_peers(
        tmp_path,
        {"peer": _SERVER},
        [
            # The record body does not repeat the server.
            ["unifi_wireguard_peer", f"{_SERVER}:{_PEER_NEW}",
             {"_id": _PEER_NEW, "name": "peer-a", "public_key": "placeholder-key-a="}],
            # A bare id names no server, even one spelled like the server's.
            ["unifi_wireguard_peer", _SERVER,
             {"_id": _SERVER, "name": "peer-a", "network_id": _SERVER,
              "public_key": "placeholder-key-a="}],
        ],
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status, item.import_id) for item in preview.refusals] == [
        ("unifi_wireguard_peer.peer", "matched", f"{_SERVER}:{_PEER_NEW}"),
    ]
    assert _SERVER not in {finding.value for finding in preview.left}


def test_a_peer_under_an_unmapped_server_skips_the_record_a_whole_key_took(
    tmp_path: Path,
) -> None:
    """Catches a record matched by a whole key staying a choice for a partial one."""
    inputs = _unmanaged_server_peers(
        tmp_path,
        # The first peer's server is live; the second's maps nowhere yet.
        {"peer": _SERVER, "peer_2": _SITE_OLD["wg"]},
        [
            _peer_record(_SERVER, _PEER_NEW, "peer-a", "placeholder-key-a="),
            _peer_record(_SERVER_2, _PEER_NEW_2, "peer-a", "placeholder-key-a="),
        ],
    )

    preview = plan_rekey(inputs)

    assert [(item.address, item.status, item.import_id) for item in preview.refusals] == [
        ("unifi_wireguard_peer.peer", "matched", f"{_SERVER}:{_PEER_NEW}"),
        ("unifi_wireguard_peer.peer_2", "matched", f"{_SERVER_2}:{_PEER_NEW_2}"),
    ]
    assert _learned_rows(preview) == [
        ("unifi_wireguard_peer.peer_2", ("network_id",), _SITE_OLD["wg"], _SERVER_2, False),
    ]


_GROUP_OLD = ("6a9d37ad3346f05e9f31f501", "6a9d37ad3346f05e9f31f502")
_GROUP_NEW = ("1c0ffee0-0000-4000-8000-0000000000c1", "1c0ffee0-0000-4000-8000-0000000000c2")


def _ap_group_site(
    tmp_path: Path, extra: dict[str, tuple[dict[str, object], dict[str, object]]]
) -> RekeyInputs:
    """A wlan whose two AP groups moved, one of them found by a data source."""
    wlan = "unifi_wlan.guest"
    lookup = "data.unifi_ap_group.first"
    hcl = (
        'data "unifi_ap_group" "first" {\n  name = "group-one"\n}\n\n'
        'resource "unifi_wlan" "guest" {\n'
        f'  ap_group_ids = [data.unifi_ap_group.first.id, "{_GROUP_OLD[1]}"]\n}}\n'
    )
    values = {"name": "wlan-one", "site": "default"}
    before: dict[str, dict[str, object]] = {
        lookup: {"id": _GROUP_OLD[0], "name": "group-one"},
        wlan: {**values, "id": _SITE_OLD["established"], "ap_group_ids": list(_GROUP_OLD)},
    }
    after: dict[str, dict[str, object]] = {
        lookup: {"id": _GROUP_NEW[0], "name": "group-one"},
        # A set comes back in no particular order.
        wlan: {**values, "id": _SITE_NEW["established"],
               "ap_group_ids": [_GROUP_NEW[1], _GROUP_NEW[0]]},
    }
    for address, (old, new) in extra.items():
        before[address], after[address] = old, new
    return _site(
        tmp_path,
        hcl=hcl,
        before=before,
        after=after,
        refused=(),
        records=[["unifi_ap_group", group, {"_id": group, "name": name}]
                 for group, name in zip(_GROUP_NEW, ("group-one", "group-two"), strict=True)],
    )


def test_a_set_member_a_mapping_explains_leaves_the_other_to_pair(tmp_path: Path) -> None:
    """Catches two moved set members never pairing although a mapping explains one."""
    preview = plan_rekey(_ap_group_site(tmp_path, {}))

    assert IdMapping("data.unifi_ap_group.first", _GROUP_OLD[0], _GROUP_NEW[0],
                     "data_source") in preview.mappings
    assert _learned_rows(preview) == [
        ("unifi_wlan.guest", ("ap_group_ids", 0), _GROUP_OLD[1], _GROUP_NEW[1], False),
    ]
    assert not preview.blocked


def test_a_type_the_schema_does_not_serve_does_not_stop_learning(tmp_path: Path) -> None:
    """Catches one unknown drifted object ending learning for every object after it."""
    preview = plan_rekey(_ap_group_site(tmp_path, {
        "unifi_unknown.thing": ({"id": _SITE_OLD["peer"], "name": "thing-one"},
                                {"id": _SITE_OLD["peer"], "name": "thing-two"}),
    }))

    assert [row[3] for row in _learned_rows(preview)] == [_GROUP_NEW[1]]


def test_an_id_held_only_inside_a_composite_import_id_is_live(tmp_path: Path) -> None:
    """Catches a server id the controller still holds reported as a stale literal."""
    hcl = f'locals {{\n  server = "{_SERVER}"\n}}\n'

    def site(records: list[list[object]]) -> RekeyInputs:
        return _site(tmp_path, hcl=hcl, before={}, after={}, refused=(), records=records)

    assert [finding.value for finding in plan_rekey(site([])).left] == [_SERVER]
    peer = _peer_record(_SERVER, _PEER_NEW, "peer-a", "placeholder-key-a=")
    assert plan_rekey(site([peer])).left == ()


def test_an_unambiguous_pair_is_one_neither_side_shares() -> None:
    """Catches two old ids moving onto one new id being trusted to complete a key."""
    evidence = {(_A, _NA), (_B, _NA), (_C, _NC), (_C, _NB)}

    assert _unambiguous(evidence | {(_SITE_OLD["lan"], _SITE_NEW["lan"])}) == {
        _SITE_OLD["lan"]: _SITE_NEW["lan"],
    }


def test_learned_rows_come_out_in_a_stable_order() -> None:
    """Catches the receipt listing one object's learned attributes in set order."""
    rows = {
        LearnedId("unifi_firewall_zone.lan", ("network_ids", position), _A, _NA)
        for position in range(8)
    }

    assert [row.attribute_path for row in _check_learned((), rows)] == [
        ("network_ids", position) for position in range(8)
    ]


@pytest.mark.parametrize(
    ("value", "path", "found"),
    [
        ({"ids": [_A, _B]}, ("ids", 1), _B),
        ({"ids": [_A, _B]}, ("ids", 2), None),
        ({}, ("ids", 0), None),
        ({"ids": [_A]}, ("ids", "name"), None),
    ],
)
def test_a_finding_path_reads_back_only_what_is_there(
    value: dict[str, object], path: tuple[str | int, ...], found: str | None
) -> None:
    """Catches reading a refreshed value past its end, or through the wrong kind of step."""
    assert _at(_frozen(value), path) == found
