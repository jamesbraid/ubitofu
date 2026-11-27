# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Tests for stable command outcomes and private receipt output."""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path, PurePosixPath

import pytest

from ubitofu.errors import ReceiptPathError, UbitofuError
from ubitofu.values import freeze_value

# Generation and reconciliation name every input a preview consumed,
# including what references resolved against.
_PREVIEW_DIGESTS = (
    ("active_source", "a" * 64),
    ("controller", "b" * 64),
    ("controller_objects", "c" * 64),
    ("provider_schema", "d" * 64),
)


def _outcome(*, blocked: bool = False, items=(), digests=None, payload=None):
    from ubitofu.outcomes import CommandOutcome

    return CommandOutcome(
        command="reconcile",
        changed=True,
        blocked=blocked,
        summary="reconciliation complete",
        items=tuple(items),
        input_digests=(
            _PREVIEW_DIGESTS
            if digests is None
            else tuple(digests)
        ),
        payload=(
            freeze_value(
                {
                    "changed_paths": ["main.tf"],
                    "candidate_digests": [["main.tf", "a" * 64]],
                }
            )
            if payload is None
            else freeze_value(payload)
        ),
    )


def test_receipt_is_canonical_deterministic_and_has_one_newline() -> None:
    """Catches JSON output depending on incoming item or digest ordering."""
    from ubitofu.outcomes import OutcomeItem, opaque_reference, render_json

    first = _outcome(
        items=(
            OutcomeItem(
                "captured_change", "info", opaque_reference("z"), "captured controller changes"
            ),
            OutcomeItem("advisory", "warning", opaque_reference("a"), "operator attention advised"),
        )
    )
    second = _outcome(
        items=tuple(reversed(first.items)),
    )
    reversed_digests = _outcome(
        digests=tuple(reversed(_PREVIEW_DIGESTS)),
    )

    rendered = render_json(first)

    assert rendered == render_json(second)
    assert render_json(_outcome()) == render_json(reversed_digests)
    assert rendered.endswith(b"\n")
    assert not rendered.endswith(b"\n\n")
    assert (
        rendered
        == json.dumps(
            json.loads(rendered), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        + b"\n"
    )
    document = json.loads(rendered)
    assert document["schema"] == "dev.ubitofu.receipt"
    assert document["version"] == 1
    assert [item["reason_code"] for item in document["outcome"]["items"]] == [
        "advisory",
        "captured_change",
    ]


@pytest.mark.parametrize("command", ["generate", "inspect"])
def test_accepted_exclusion_is_a_closed_nonblocking_outcome_item(command: str) -> None:
    from ubitofu.outcomes import CommandOutcome, OutcomeItem, OutcomeSubject

    payload = (
        freeze_value({"changed_paths": [], "candidate_digests": []})
        if command == "generate"
        else None
    )
    outcome = CommandOutcome(
        command=command,
        changed=False,
        blocked=False,
        summary=f"{'generation preview' if command == 'generate' else 'inspection'} complete",
        items=(
            OutcomeItem(
                "accepted_exclusion",
                "warning",
                None,
                "controller object is intentionally excluded",
                subject=OutcomeSubject("resource", "unifi_device"),
            ),
        ),
        input_digests=(
            _PREVIEW_DIGESTS
            if command == "generate"
            else (("controller", "b" * 64), ("provider_schema", "c" * 64))
        ),
        payload=payload,
    )

    assert outcome.blocked is False
    assert outcome.items[0].reason_code == "accepted_exclusion"


@pytest.mark.parametrize(
    "summary,reason,message,payload",
    [
        (
            "password abc123",
            "advisory",
            "operator attention advised",
            {"changed_paths": ["main.tf"]},
        ),
        ("reconciliation complete", "advisory", "password abc123", {"changed_paths": ["main.tf"]}),
        (
            "reconciliation complete",
            "advisory",
            'resource "unifi_network" "lan" {}',
            {"changed_paths": ["main.tf"]},
        ),
        (
            "reconciliation complete",
            "advisory",
            "stderr password abc123",
            {"changed_paths": ["main.tf"]},
        ),
        (
            "reconciliation complete",
            "advisory",
            '{"meta":{"rc":"ok"},"data":{"password":"abc123"}}',
            {"password": "abc123"},
        ),
        (
            "reconciliation complete",
            "advisory",
            "operator attention advised",
            {"changed_paths": ["abc123"]},
        ),
    ],
)
def test_outcome_rejects_untrusted_safe_character_diagnostics_and_payload(
    summary: str, reason: str, message: str, payload: object
) -> None:
    """Catches a character filter mistaking secrets or raw input for public data."""
    from ubitofu.outcomes import CommandOutcome, OutcomeItem

    with pytest.raises(ValueError):
        CommandOutcome(
            command="reconcile",
            changed=False,
            blocked=False,
            summary=summary,
            items=(OutcomeItem(reason, "warning", None, message),),
            input_digests=(),
            payload=freeze_value(payload),
        )


def test_outcome_rejects_unknown_or_mismatched_public_item_vocabulary() -> None:
    """Catches future callers inventing a public message without extending v1."""
    from ubitofu.outcomes import OutcomeItem

    with pytest.raises(ValueError):
        OutcomeItem("unknown", "warning", None, "operator attention advised")
    with pytest.raises(ValueError):
        OutcomeItem("advisory", "info", None, "operator attention advised")
    with pytest.raises(ValueError):
        OutcomeItem("advisory", "warning", None, "different message")


def test_outcome_items_accept_supported_opentofu_addresses_or_opaque_references() -> None:
    """Catches valid module/index identities failing while documents enter receipts."""
    from ubitofu.outcomes import OutcomeItem, opaque_reference

    reference = opaque_reference('unifi_network.a["secret"]')
    assert reference == opaque_reference('unifi_network.a["secret"]')
    assert reference != opaque_reference("password.value")
    assert reference.startswith("ref-")
    assert len(reference) == 68
    assert OutcomeItem("captured_change", "info", reference, "captured controller changes")
    assert OutcomeItem(
        "captured_change", "info", "unifi_network.a", "captured controller changes"
    )
    for address in (
        'unifi_network.a["guest"]',
        "unifi_network.a[2]",
        "data.unifi_network.a",
        'module.edge[0].module.site.unifi_network.a["guest"]',
    ):
        assert OutcomeItem(
            "captured_change", "info", address, "captured controller changes"
        ).address == address
    for raw in (
        "unifi_network.a.name",
        '{"password":"abc123"}',
        "unifi_network." + "a" * 600,
    ):
        with pytest.raises(ValueError):
            OutcomeItem("captured_change", "info", raw, "captured controller changes")


def test_outcome_subjects_are_typed_bounded_and_value_free() -> None:
    from ubitofu.outcomes import OutcomeSubject

    assert OutcomeSubject("endpoint", "v2/api/site/{site}/nat").identifier.endswith("/nat")
    assert OutcomeSubject("field", "mgmt.led_enabled").kind == "field"
    for kind, identifier in (
        ("endpoint", "../secret"),
        ("field", "mgmt/secret"),
        ("field", "x" * 121),
        ("unknown", "mgmt"),
    ):
        with pytest.raises(ValueError):
            OutcomeSubject(kind, identifier)  # type: ignore[arg-type]


def test_command_profiles_accept_only_their_declared_schema() -> None:
    """Catches later commands bypassing the v1 profile registry."""
    from ubitofu import outcomes
    from ubitofu.outcomes import OutcomeItem

    profiles = {
        "generate": (
            "generation preview complete",
            _PREVIEW_DIGESTS,
            _preview_payload(),
        ),
        "reconcile": (
            "reconciliation complete",
            _PREVIEW_DIGESTS,
            _preview_payload(),
        ),
        "check": (
            "saved plan check complete",
            (
                ("saved_plan", "a" * 64),
                ("active_source", "b" * 64),
                ("plan_time_live", "c" * 64),
                ("fresh_controller", "d" * 64),
            ),
            None,
        ),
        "inspect": (
            "inspection complete",
            (("controller", "a" * 64), ("provider_schema", "b" * 64)),
            None,
        ),
        "rekey": (
            "id migration complete",
            (("active_source", "a" * 64), ("controller", "b" * 64)),
            _rekey_payload(),
        ),
        "health_snapshot": (
            "health snapshot complete",
            (("controller", "a" * 64),),
            _health_payload(),
        ),
        "health_compare": (
            "health comparison complete",
            (("health_before", "a" * 64), ("health_after", "b" * 64)),
            _health_payload(),
        ),
    }

    assert set(outcomes.COMMAND_PROFILES) == set(profiles)
    for command, (summary, digests, payload) in profiles.items():
        outcome = outcomes.CommandOutcome(
            command, False, False, summary, (), digests, freeze_value(payload)
        )
        assert outcome.command == command
    with pytest.raises(ValueError):
        outcomes.CommandOutcome(
            "check",
            False,
            False,
            "saved plan check complete",
            (OutcomeItem("captured_change", "info", None, "captured controller changes"),),
            profiles["check"][1],
            None,
        )


def test_preview_and_health_payloads_are_canonical_unique_and_closed() -> None:
    """Catches receipt payloads drifting from deterministic public identities."""
    from ubitofu.outcomes import CommandOutcome, opaque_reference

    preview = CommandOutcome(
        "reconcile",
        True,
        False,
        "reconciliation complete",
        (),
        _PREVIEW_DIGESTS,
        freeze_value(
            {
                "changed_paths": ["z.tf", "a.tf"],
                "candidate_digests": [["z.tf", None], ["a.tf", "c" * 64]],
            }
        ),
    )
    assert preview.payload == freeze_value(
        {
            "changed_paths": ["a.tf", "z.tf"],
            "candidate_digests": [["a.tf", "c" * 64], ["z.tf", None]],
        }
    )
    with pytest.raises(ValueError):
        CommandOutcome(
            "reconcile",
            True,
            False,
            "reconciliation complete",
            (),
            _PREVIEW_DIGESTS,
            freeze_value({"changed_paths": ["a.tf", "a.tf"], "candidate_digests": []}),
        )

    first = opaque_reference("network")
    second = opaque_reference("gateway")
    health = CommandOutcome(
        "health_snapshot",
        False,
        False,
        "health snapshot complete",
        (),
        (("controller", "a" * 64),),
        freeze_value(
            {
                "subsystems": [
                    {"ref": second, "status": "warning", "rank": 1},
                    {"ref": first, "status": "ok", "rank": 0},
                ]
            }
        ),
    )
    assert health.payload == freeze_value(
        {
            "subsystems": [
                {"ref": first, "status": "ok", "rank": 0},
                {"ref": second, "status": "warning", "rank": 1},
            ]
        }
    )
    with pytest.raises(ValueError):
        CommandOutcome(
            "health_snapshot",
            False,
            False,
            "health snapshot complete",
            (),
            (("controller", "a" * 64),),
            freeze_value({"subsystems": [{"ref": first, "status": "ok", "rank": 0}] * 2}),
        )
    with pytest.raises(ValueError):
        CommandOutcome(
            "health_snapshot",
            False,
            False,
            "health snapshot complete",
            (),
            (("controller", "a" * 64),),
            freeze_value({"subsystems": [{"ref": 7, "status": "ok", "rank": 0}]}),
        )


def test_only_generate_preview_can_include_exact_coverage_markdown() -> None:
    from ubitofu.outcomes import CommandOutcome

    digests = _PREVIEW_DIGESTS
    payload = freeze_value(
        {
            "changed_paths": ["COVERAGE.md", "generated.tf"],
            "candidate_digests": [
                ["COVERAGE.md", "d" * 64],
                ["generated.tf", "e" * 64],
            ],
        }
    )

    outcome = CommandOutcome(
        "generate", True, False, "generation preview complete", (), digests, payload
    )
    assert outcome.payload == payload

    with pytest.raises(ValueError):
        CommandOutcome(
            "reconcile",
            True,
            False,
            "reconciliation complete",
            (),
            _PREVIEW_DIGESTS,
            payload,
        )
    for markdown in ("README.md", "nested/COVERAGE.md"):
        with pytest.raises(ValueError):
            CommandOutcome(
                "generate",
                True,
                False,
                "generation preview complete",
                (),
                digests,
                freeze_value(
                    {
                        "changed_paths": [markdown],
                        "candidate_digests": [[markdown, "d" * 64]],
                    }
                ),
            )


@pytest.mark.parametrize(
    ("command", "summary", "digests"),
    [
        (
            "generate",
            "generation preview complete",
            _PREVIEW_DIGESTS,
        ),
        (
            "reconcile",
            "reconciliation complete",
            _PREVIEW_DIGESTS,
        ),
    ],
)
def test_human_preview_outcomes_render_only_canonical_changed_paths(
    command: str, summary: str, digests: tuple[tuple[str, str], ...]
) -> None:
    """Catches dry-run output omitting files or leaking candidate metadata."""
    from ubitofu.outcomes import CommandOutcome, render_human

    outcome = CommandOutcome(
        command,
        True,
        False,
        summary,
        (),
        digests,
        freeze_value(
            {
                "changed_paths": ["z.tf", "a.tf"],
                "candidate_digests": [["z.tf", "d" * 64], ["a.tf", "e" * 64]],
            }
        ),
    )

    assert render_human(outcome) == f"{summary}\nChanged paths:\n  a.tf\n  z.tf\n"
    assert "d" * 64 not in render_human(outcome)
    assert "e" * 64 not in render_human(outcome)


def test_human_nonpreview_outcomes_do_not_render_changed_paths() -> None:
    """Catches generic human rendering inventing a preview section for other commands."""
    from ubitofu.outcomes import CommandOutcome, render_human

    outcome = CommandOutcome(
        "check",
        False,
        False,
        "saved plan check complete",
        (),
        (
            ("saved_plan", "a" * 64),
            ("active_source", "b" * 64),
            ("plan_time_live", "c" * 64),
            ("fresh_controller", "d" * 64),
        ),
        None,
    )

    assert render_human(outcome) == "saved plan check complete\n"


def test_blocking_item_and_outcome_flags_agree_both_ways() -> None:
    """Catches a receipt emitting a blocking reason with a success exit code."""
    from ubitofu.outcomes import OutcomeItem

    blocking = OutcomeItem("reconciliation_blocked", "blocking", None, "reconciliation blocked")
    with pytest.raises(ValueError):
        _outcome(blocked=False, items=(blocking,))
    with pytest.raises(ValueError):
        _outcome(blocked=True)
    assert _outcome(
        blocked=False,
        items=(OutcomeItem("advisory", "warning", None, "operator attention advised"),),
    )
    assert _outcome(blocked=True, items=(blocking,))


def _preview_payload() -> dict[str, object]:
    return {
        "changed_paths": ["main.tf"],
        "candidate_digests": [["main.tf", "a" * 64]],
    }


def _rekey_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        **_preview_payload(),
        "mappings": [],
        "learned": [],
        "refused": [],
        "rewrites": [],
        "literals": [],
        "deferred": [],
        "steps": [],
        "written": False,
    }
    payload.update(overrides)
    return payload


def _health_payload() -> dict[str, object]:
    from ubitofu.outcomes import opaque_reference

    return {"subsystems": [{"ref": opaque_reference("network"), "status": "ok", "rank": 0}]}


@pytest.mark.parametrize("blocked,expected", [(False, 0), (True, 3)])
def test_domain_exit_code_is_only_success_or_blocking(blocked: bool, expected: int) -> None:
    """Catches receipt rendering growing command-specific status codes."""
    from ubitofu.outcomes import OutcomeItem, exit_code

    item = (
        OutcomeItem("reconciliation_blocked", "blocking", None, "reconciliation blocked")
        if blocked
        else OutcomeItem("advisory", "warning", None, "operator attention advised")
    )
    assert exit_code(_outcome(blocked=blocked, items=(item,))) == expected


def test_decode_receipt_v1_requires_contract_fields_and_ignores_unknown_optional() -> None:
    """Catches accidental breaking changes to version-one receipt readers."""
    from ubitofu.outcomes import ReceiptEnvelope, decode_receipt, render_json

    document = json.loads(render_json(_outcome()))
    document["new_optional_field"] = {"future": True}
    document["outcome"]["future_note"] = "ignored"

    decoded = decode_receipt(json.dumps(document).encode())

    assert isinstance(decoded, ReceiptEnvelope)
    assert decoded.outcome.command == "reconcile"
    del document["outcome"]["payload"]
    with pytest.raises(UbitofuError):
        decode_receipt(json.dumps(document).encode())
    document["outcome"]["payload"] = None
    document["schema"] = "example.invalid"
    with pytest.raises(UbitofuError):
        decode_receipt(json.dumps(document).encode())
    with pytest.raises(UbitofuError):
        decode_receipt(
            b'{"schema":"dev.ubitofu.receipt","schema":"dev.ubitofu.receipt","version":1}'
        )


def test_decode_receipt_rejects_oversized_and_deep_documents() -> None:
    """Catches an untrusted receipt consuming unbounded parser memory or depth."""
    from ubitofu.outcomes import decode_receipt, render_json

    with pytest.raises(UbitofuError):
        decode_receipt(b"{" + b"x" * (128 * 1024) + b"}")
    deeply_nested = "[" * 40 + "0" + "]" * 40
    with pytest.raises(UbitofuError):
        decode_receipt(deeply_nested.encode())
    document = json.loads(render_json(_outcome()))
    document["future"] = "x" * 241
    with pytest.raises(UbitofuError):
        decode_receipt(json.dumps(document).encode())
    too_many_values = b"[" + b",".join(b"0" for _ in range(4097)) + b"]"
    with pytest.raises(UbitofuError):
        decode_receipt(too_many_values)


def test_large_no_change_reconcile_receipt_aggregates_and_round_trips() -> None:
    """Catches routine per-resource rows exhausting the bounded v1 envelope."""
    from ubitofu.module_index import ModuleIndex
    from ubitofu.outcomes import decode_receipt, reconcile_outcome, render_json
    from ubitofu.reconcile_model import (
        Disposition,
        ReasonCode,
        ReconcilePlan,
        ReconcileSnapshot,
        ResourceDecision,
        parse_opentofu_address,
    )
    from ubitofu.reconcile_renderer import ReconcilePreview

    decisions = tuple(
        ResourceDecision(
            parse_opentofu_address(f"unifi_network.network_{index}"),
            Disposition.NO_CHANGE,
            ReasonCode.NO_CHANGE,
            (),
            (),
        )
        for index in range(100)
    )
    module = ModuleIndex((), (), (), (), ())
    snapshot = ReconcileSnapshot((), module, (), "b" * 64)
    preview = ReconcilePreview(snapshot, ReconcilePlan(decisions), (), (), ())

    outcome = reconcile_outcome(preview)
    raw = render_json(outcome)

    assert [(item.reason_code, item.address) for item in outcome.items] == [
        ("no_change", None)
    ]
    assert decode_receipt(raw).outcome == outcome


def test_writer_enforces_the_same_receipt_shape_bound_as_reader() -> None:
    from ubitofu.outcomes import OutcomeItem, render_json

    crowded = _outcome(
        items=tuple(
            OutcomeItem("advisory", "warning", None, "operator attention advised")
            for _ in range(4097)
        )
    )

    with pytest.raises(ValueError, match="too many"):
        render_json(crowded)


def test_one_hundred_nonroutine_decisions_fit_the_receipt_contract() -> None:
    from ubitofu.module_index import ModuleIndex
    from ubitofu.outcomes import decode_receipt, reconcile_outcome, render_json
    from ubitofu.reconcile_model import (
        Disposition,
        ReasonCode,
        ReconcilePlan,
        ReconcileSnapshot,
        ResourceDecision,
        parse_opentofu_address,
    )
    from ubitofu.reconcile_renderer import ReconcilePreview

    plan = ReconcilePlan(
        tuple(
            ResourceDecision(
                parse_opentofu_address(f"unifi_network.network_{index}"),
                Disposition.PRESERVE_CODE,
                ReasonCode.CODE_ONLY_CHANGE,
                (),
                (),
            )
            for index in range(100)
        )
    )
    snapshot = ReconcileSnapshot((), ModuleIndex((), (), (), (), ()), (), "b" * 64)
    outcome = reconcile_outcome(ReconcilePreview(snapshot, plan, (), (), ()))

    assert len(outcome.items) == 100
    assert decode_receipt(render_json(outcome)).outcome == outcome


def test_conflict_outcome_exposes_value_free_address_source_and_attribute_paths(
    tmp_path,
) -> None:
    """Catches a blocking receipt that cannot tell an operator where to resolve it."""
    import hashlib

    from ubitofu.module_index import index_effective_module
    from ubitofu.outcomes import decode_receipt, reconcile_outcome, render_human, render_json
    from ubitofu.reconcile_model import (
        Disposition,
        ReasonCode,
        ReconcilePlan,
        ReconcileSnapshot,
        ResourceDecision,
        parse_opentofu_address,
    )
    from ubitofu.reconcile_renderer import ReconcilePreview

    secret = "synthetic-controller-secret"
    (tmp_path / "main.tf").write_text(
        f'resource "unifi_wlan" "guest" {{ passphrase = "{secret}" }}\n'
    )
    address = parse_opentofu_address("unifi_wlan.guest")
    decision = ResourceDecision(
        address,
        Disposition.CONFLICT,
        ReasonCode.CONCURRENT_VALUE_CONFLICT,
        (),
        (),
        source_path=PurePosixPath("main.tf"),
        conflict_paths=(("security", "enabled"), ("passphrase",)),
    )
    snapshot = ReconcileSnapshot(
        (), index_effective_module(workdir=tmp_path), (), "b" * 64
    )
    outcome = reconcile_outcome(
        ReconcilePreview(snapshot, ReconcilePlan((decision,)), (), (), ())
    )

    human = render_human(outcome)
    raw = render_json(outcome)
    document = json.loads(raw)
    item = next(
        item
        for item in document["outcome"]["items"]
        if item["reason_code"] == "concurrent_value_conflict"
    )
    assert item["address"] == "unifi_wlan.guest"
    assert item["source_path"] == "main.tf"
    assert item["attribute_paths"] == [["passphrase"], ["security", "enabled"]]
    assert "unifi_wlan.guest" in human
    assert "main.tf" in human
    assert "security.enabled" in human
    assert secret not in human and secret.encode() not in raw
    assert hashlib.sha256(secret.encode()).hexdigest().encode() not in raw
    assert decode_receipt(raw).outcome == outcome


def test_source_digest_is_order_independent_and_length_prefixed() -> None:
    """Catches ambiguous concatenation of path and source bytes."""
    from ubitofu.outcomes import digest_active_source

    first = ((PurePosixPath("a"), b"bc"), (PurePosixPath("d"), b"ef"))
    reordered = tuple(reversed(first))
    ambiguous = ((PurePosixPath("ab"), b"c"), (PurePosixPath("d"), b"ef"))

    assert digest_active_source(first) == digest_active_source(reordered)
    assert digest_active_source(first) != digest_active_source(ambiguous)
    for duplicate in (
        ((PurePosixPath("a"), b"first"), (PurePosixPath("a"), b"first")),
        ((PurePosixPath("a"), b"first"), (PurePosixPath("a"), b"second")),
    ):
        with pytest.raises(ValueError):
            digest_active_source(duplicate)


def test_controller_digest_is_order_independent_and_length_prefixed() -> None:
    """Catches ambiguous concatenation of normalized controller observations."""
    from ubitofu.outcomes import digest_controller_observations

    first = (("a", freeze_value({"value": "bc"})), ("d", freeze_value({"value": "ef"})))
    reordered = tuple(reversed(first))
    ambiguous = (("ab", freeze_value({"value": "c"})), ("d", freeze_value({"value": "ef"})))

    assert digest_controller_observations(first) == digest_controller_observations(reordered)
    assert digest_controller_observations(first) != digest_controller_observations(ambiguous)
    for duplicate in (
        (("unifi_network.lan", freeze_value({"vlan": 10})),) * 2,
        (
            ("unifi_network.lan", freeze_value({"vlan": 10})),
            ("unifi_network.lan", freeze_value({"vlan": 20})),
        ),
    ):
        with pytest.raises(ValueError):
            digest_controller_observations(duplicate)


def test_provider_schema_digest_keys_data_sources_apart_from_resources() -> None:
    """Catches a data source schema change slipping past, or changing resource-only digests."""
    from ubitofu.outcomes import digest_provider_schema

    block = freeze_value({"block": {"attributes": {}}})
    other = freeze_value({"block": {"attributes": {"name": {"type": "string"}}}})
    resources = (("unifi_network", block),)

    assert digest_provider_schema(resources) == digest_provider_schema(resources, ())
    assert len(
        {
            digest_provider_schema(resources),
            digest_provider_schema(resources, (("unifi_network", block),)),
            digest_provider_schema(resources, (("unifi_network", other),)),
            digest_provider_schema((), (("unifi_network", block),)),
        }
    ) == 4
    with pytest.raises(ValueError, match="^duplicate provider schema resource$"):
        digest_provider_schema((), (("unifi_network", block),) * 2)
    with pytest.raises(ValueError, match="^invalid provider schema digest input$"):
        digest_provider_schema((), (("unifi_network", {}),))  # type: ignore[arg-type]


def test_reconcile_digests_pin_what_appended_references_resolved_against() -> None:
    """Catches a receipt that cannot tell a changed enumeration or lookup schema apart."""
    from dataclasses import replace

    from ubitofu.module_index import ModuleIndex
    from ubitofu.outcomes import reconcile_outcome
    from ubitofu.reconcile_model import (
        ControllerObject,
        ProviderSchema,
        ReconcilePlan,
        ReconcileSnapshot,
    )
    from ubitofu.reconcile_renderer import ReconcilePreview

    zone = ControllerObject(
        "v2/api/site/{site}/firewall/zone",
        ("unifi_firewall_zone",),
        "a10000000000000000000003",
        "External",
        "default",
    )
    other = replace(zone, object_id="a10000000000000000000002", name="Internal")
    block = freeze_value({"block": {"attributes": {}}})
    schema = ProviderSchema((("unifi_network", block),), (("unifi_firewall_zone", block),))

    def digests(
        objects: tuple[ControllerObject, ...], provider: ProviderSchema = schema
    ) -> dict[str, str]:
        snapshot = ReconcileSnapshot(
            (), ModuleIndex((), (), (), (), ()), (), "c" * 64, provider, objects
        )
        preview = ReconcilePreview(snapshot, ReconcilePlan(()), (), (), ())
        return dict(reconcile_outcome(preview).input_digests)

    base = digests((zone, other))
    assert digests((other, zone)) == base
    changed = [
        digests((replace(zone, **{field: value}), other))["controller_objects"]
        for field, value in (
            ("endpoint", "rest/networkconf"),
            ("resource_types", ("unifi_network",)),
            ("object_id", "a10000000000000000000004"),
            ("name", "Outside"),
            ("site", "branch"),
        )
    ]
    assert len({base["controller_objects"], *changed}) == 6
    assert digests((zone,))["controller_objects"] != base["controller_objects"]
    stale_lookup = digests(
        (zone, other), ProviderSchema(schema.resources, (("unifi_network", block),))
    )
    assert stale_lookup["provider_schema"] != base["provider_schema"]
    assert stale_lookup["controller_objects"] == base["controller_objects"]
    stale_resource = digests((zone, other), ProviderSchema((), schema.data_sources))
    assert stale_resource["provider_schema"] != base["provider_schema"]
    # Receipts carry this digest, so its encoding is part of the contract.
    assert digests((zone,))["controller_objects"] == (
        "a7a5619c84e2c2bb1f33f099ac945225766e57ddfd70eb97828b515f70d20ebd"
    )


def test_emit_output_writes_human_or_json_to_stdout() -> None:
    """Catches output mode re-classifying or serializing a second outcome."""
    from ubitofu.outcomes import emit_output, render_human, render_json

    outcome = _outcome()
    human_stdout = io.StringIO()
    json_stdout = io.StringIO()

    emit_output(
        outcome, format="human", output="-", stdout=human_stdout, owner_root=Path.cwd()
    )
    emit_output(
        outcome, format="json", output="-", stdout=json_stdout, owner_root=Path.cwd()
    )

    assert human_stdout.getvalue() == render_human(outcome)
    assert json_stdout.getvalue().encode("ascii") == render_json(outcome)


@pytest.mark.parametrize("written", [None, 0, 1])
def test_emit_output_rejects_nonexact_stdout_writes(written: int | None) -> None:
    """Catches treating buffered or partial stdout writes as a completed receipt."""
    from ubitofu.outcomes import emit_output

    class ShortStream:
        def write(self, value: str) -> int | None:
            return written

    with pytest.raises(UbitofuError):
        emit_output(
            _outcome(),
            format="json",
            output="-",
            stdout=ShortStream(),
            owner_root=Path.cwd(),
        )


def test_emit_output_creates_or_replaces_a_private_regular_file(tmp_path: Path) -> None:
    """Catches receipt files inheriting public permissions or stale bytes."""
    from ubitofu.outcomes import emit_output, render_json

    destination = tmp_path / "receipt.json"
    outcome = _outcome()
    emit_output(
        outcome,
        format="json",
        output=str(destination),
        stdout=io.StringIO(),
        owner_root=tmp_path,
    )
    assert destination.read_bytes() == render_json(outcome)
    assert stat.S_IMODE(destination.lstat().st_mode) == 0o600

    destination.write_text("old", encoding="ascii")
    os.chmod(destination, 0o644)
    emit_output(
        outcome,
        format="json",
        output=str(destination),
        stdout=io.StringIO(),
        owner_root=tmp_path,
    )
    assert destination.read_bytes() == render_json(outcome)
    assert stat.S_IMODE(destination.lstat().st_mode) == 0o600


def test_emit_output_rejects_symlink_and_nonregular_destinations_or_parents(tmp_path: Path) -> None:
    """Catches a receipt path redirecting writes outside its requested location."""
    from ubitofu.outcomes import emit_output

    outcome = _outcome()
    target = tmp_path / "target.json"
    target.write_text("target", encoding="ascii")
    destination = tmp_path / "receipt.json"
    destination.symlink_to(target)
    with pytest.raises(UbitofuError):
        emit_output(
            outcome,
            format="json",
            output=str(destination),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )

    fifo = tmp_path / "receipt.fifo"
    os.mkfifo(fifo)
    with pytest.raises(UbitofuError):
        emit_output(
            outcome,
            format="json",
            output=str(fifo),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )

    real_parent = tmp_path / "real"
    real_parent.mkdir()
    symlink_parent = tmp_path / "linked"
    symlink_parent.symlink_to(real_parent, target_is_directory=True)
    with pytest.raises(UbitofuError):
        emit_output(
            outcome,
            format="json",
            output=str(symlink_parent / "receipt.json"),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )
    with pytest.raises(UbitofuError):
        emit_output(
            outcome,
            format="json",
            output=str(symlink_parent / ".." / "escaped.json"),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )


def test_emit_output_rejects_owner_mismatch(tmp_path: Path, monkeypatch) -> None:
    """Catches replacing a receipt file belonging to another account."""
    from ubitofu import outcomes

    destination = tmp_path / "receipt.json"
    destination.write_text("old", encoding="ascii")
    actual_lstat = outcomes.os.lstat

    def foreign_owner(path):
        result = actual_lstat(path)
        if Path(path) == destination:
            return os.stat_result(
                (
                    result.st_mode,
                    result.st_ino,
                    result.st_dev,
                    result.st_nlink,
                    result.st_uid + 1,
                    result.st_gid,
                    result.st_size,
                    result.st_atime,
                    result.st_mtime,
                    result.st_ctime,
                )
            )
        return result

    monkeypatch.setattr(outcomes.os, "lstat", foreign_owner)
    uid = tmp_path.stat().st_uid
    error = _emit(destination, tmp_path)
    assert error == _refused("output", destination, destination, "receipt", "owner", uid, uid + 1)


def _refused(direction, receipt: Path, path: Path, component, problem, uid, found=0):
    return ReceiptPathError(
        direction, str(receipt), str(path), component=component, owner_uid=uid,
        problem=problem, found=found,
    )


def _emit(destination: Path, owner_root: Path) -> ReceiptPathError:
    from ubitofu.outcomes import emit_output

    with pytest.raises(ReceiptPathError) as caught:
        emit_output(
            _outcome(),
            format="json",
            output=str(destination),
            stdout=io.StringIO(),
            owner_root=owner_root,
        )
    return caught.value


def test_emit_output_names_the_symlinked_parent_and_the_resolved_path(tmp_path: Path) -> None:
    """Catches macOS /tmp-style symlinked parents failing as an internal error."""
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    destination = linked / "nested" / "receipt.json"
    (real / "nested").mkdir()
    uid = tmp_path.stat().st_uid

    error = _emit(destination, tmp_path)

    assert error == _refused("output", destination, linked, "parent", "symlink", uid)
    assert list(real.rglob("*")) == [real / "nested"]


def test_emit_output_names_a_parent_that_is_missing_or_not_a_directory(tmp_path: Path) -> None:
    uid = tmp_path.stat().st_uid
    plain = tmp_path / "plain"
    plain.write_text("x", encoding="ascii")
    assert _emit(plain / "receipt.json", tmp_path) == _refused(
        "output", plain / "receipt.json", plain, "parent", "type", uid
    )
    missing = tmp_path / "missing" / "receipt.json"
    assert _emit(missing, tmp_path) == _refused(
        "output", missing, missing.parent, "parent", "unreadable", uid
    )


def test_emit_output_names_a_symlinked_or_special_destination(tmp_path: Path) -> None:
    uid = tmp_path.stat().st_uid
    target = tmp_path / "target.json"
    target.write_text("target", encoding="ascii")
    destination = tmp_path / "receipt.json"
    destination.symlink_to(target)
    assert _emit(destination, tmp_path) == _refused(
        "output", destination, destination, "receipt", "symlink", uid
    )
    assert target.read_text(encoding="ascii") == "target"
    fifo = tmp_path / "receipt.fifo"
    os.mkfifo(fifo)
    assert _emit(fifo, tmp_path) == _refused("output", fifo, fifo, "receipt", "type", uid)


def test_emit_output_names_a_workdir_that_is_not_a_directory(tmp_path: Path) -> None:
    workdir = tmp_path / "module"
    workdir.write_text("x", encoding="ascii")
    destination = tmp_path / "receipt.json"
    assert _emit(destination, workdir) == _refused(
        "output", destination, workdir, "workdir", "type", workdir.stat().st_uid
    )


def test_emit_output_resolves_a_relative_destination_against_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    linked = tmp_path / "linked"
    linked.symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.chdir(tmp_path)
    error = _emit(Path("linked/receipt.json"), tmp_path)
    assert (error.receipt, error.path) == (str(linked / "receipt.json"), str(linked))


def test_emit_output_uses_explicit_workdir_owner_instead_of_process_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    from ubitofu import outcomes

    workdir = tmp_path / "module"
    elsewhere = tmp_path / "elsewhere"
    workdir.mkdir()
    elsewhere.mkdir()
    destination = workdir / "receipt.json"
    actual_lstat = outcomes.os.lstat

    def misleading_cwd_owner(path):
        result = actual_lstat(path)
        if Path(path) == elsewhere:
            values = list(result)
            values[4] = result.st_uid + 1
            return os.stat_result(values)
        return result

    monkeypatch.chdir(elsewhere)
    monkeypatch.setattr(outcomes.os, "lstat", misleading_cwd_owner)

    outcomes.emit_output(
        _outcome(),
        format="json",
        output=str(destination),
        stdout=io.StringIO(),
        owner_root=workdir,
    )

    assert destination.stat().st_mode & 0o777 == 0o600


def test_emit_output_rejects_short_write_and_fsync_failure(tmp_path: Path, monkeypatch) -> None:
    """Catches reporting success after an incomplete or non-durable receipt write."""
    from ubitofu import outcomes

    destination = tmp_path / "receipt.json"
    old = b"old\n"
    destination.write_bytes(old)
    real_write = outcomes.os.write
    monkeypatch.setattr(outcomes.os, "write", lambda fd, value: 0)
    with pytest.raises(UbitofuError):
        outcomes.emit_output(
            _outcome(),
            format="json",
            output=str(destination),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )
    assert destination.read_bytes() == old
    monkeypatch.setattr(outcomes.os, "write", real_write)
    monkeypatch.setattr(outcomes.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("nope")))
    with pytest.raises(UbitofuError):
        outcomes.emit_output(
            _outcome(),
            format="json",
            output=str(destination),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )
    assert destination.read_bytes() == old


def test_emit_output_rechecks_destination_before_replace_and_cleans_temporary(
    tmp_path: Path, monkeypatch
) -> None:
    """Catches an editor replacing the output after its initial validation."""
    from ubitofu import outcomes

    destination = tmp_path / "receipt.json"
    destination.write_bytes(b"old\n")
    original_write_all = outcomes._write_all

    def replace_destination(fd: int, content: bytes) -> None:
        original_write_all(fd, content)
        replacement = tmp_path / "replacement.json"
        replacement.write_bytes(b"newer editor output\n")
        os.replace(replacement, destination)

    monkeypatch.setattr(outcomes, "_write_all", replace_destination)
    assert _emit(destination, tmp_path) == _refused(
        "output", destination, destination, "receipt", "changed", tmp_path.stat().st_uid
    )
    assert destination.read_bytes() == b"newer editor output\n"
    assert list(tmp_path.glob(".receipt.json.ubitofu-*.tmp")) == []


@pytest.mark.parametrize("recreate", [True, False])
def test_emit_output_rechecks_parents_before_replace(
    tmp_path: Path, monkeypatch, recreate
) -> None:
    """Catches a parent directory swapped or removed while the receipt is written."""
    from ubitofu import outcomes

    parent = tmp_path / "out"
    parent.mkdir()
    destination = parent / "receipt.json"
    original_write_all = outcomes._write_all

    def move_parent(fd: int, content: bytes) -> None:
        original_write_all(fd, content)
        parent.rename(tmp_path / "moved")
        if recreate:
            parent.mkdir()

    monkeypatch.setattr(outcomes, "_write_all", move_parent)
    assert _emit(destination, tmp_path) == _refused(
        "output", destination, parent, "parent", "changed", tmp_path.stat().st_uid
    )
    assert not destination.exists()


def test_emit_output_reports_directory_fsync_failure_after_replace(
    tmp_path: Path, monkeypatch
) -> None:
    """Catches claiming receipt durability when replacement reached the directory only."""
    from ubitofu import outcomes

    destination = tmp_path / "receipt.json"
    monkeypatch.setattr(
        outcomes,
        "_fsync_directory",
        lambda path: (_ for _ in ()).throw(OSError("synthetic directory fsync failure")),
    )
    with pytest.raises(UbitofuError):
        outcomes.emit_output(
            _outcome(),
            format="json",
            output=str(destination),
            stdout=io.StringIO(),
            owner_root=tmp_path,
        )
    assert destination.read_bytes() == outcomes.render_json(_outcome())


_MAPPING = {"address": "unifi_wlan.a", "old_id": "a" * 24, "new_id": "b" * 24, "source": "drift"}
_REFUSED = {
    "address": "unifi_wlan.a",
    "origin": "refused",
    "old_id": None,
    "status": "ambiguous",
    "import_id": None,
}
_REWRITE = {
    "source_path": "main.tf",
    "line": 3,
    "kind": "literal",
    "owner": "unifi_wlan.a",
    "old_id": "a" * 24,
    "replacement": "b" * 24,
    "reason": None,
}
_LITERAL = {
    "source_path": "main.tf",
    "line": None,
    "owner": "locals",
    "attribute_path": "zone",
    "value": "a" * 24,
    "reason": "outside_resource_or_data",
}


def _rekey_outcome(payload: dict[str, object]):
    from ubitofu.outcomes import CommandOutcome

    return CommandOutcome(
        "rekey",
        False,
        False,
        "id migration complete",
        (),
        (("active_source", "a" * 64), ("controller", "b" * 64)),
        freeze_value(payload),
    )


def test_rekey_payload_keeps_every_row_and_sorts_preview_paths() -> None:
    """Catches a valid migration receipt losing a row or a field."""
    outcome = _rekey_outcome(
        _rekey_payload(
            changed_paths=["z.tf", "a.tf"],
            candidate_digests=[["z.tf", "c" * 64], ["a.tf", "d" * 64]],
            mappings=[_MAPPING],
            refused=[_REFUSED],
            rewrites=[_REWRITE],
            literals=[_LITERAL],
            deferred=["unifi_wlan.b"],
            steps=[["tofu", "plan"]],
            written=True,
        )
    )

    assert outcome.payload == freeze_value(
        _rekey_payload(
            changed_paths=["a.tf", "z.tf"],
            candidate_digests=[["a.tf", "d" * 64], ["z.tf", "c" * 64]],
            mappings=[_MAPPING],
            refused=[_REFUSED],
            rewrites=[_REWRITE],
            literals=[_LITERAL],
            deferred=["unifi_wlan.b"],
            steps=[["tofu", "plan"]],
            written=True,
        )
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"extra": []},
        {"mappings": {"address": "unifi_wlan.a"}},
        {"mappings": [["unifi_wlan.a"]]},
        {"mappings": [{**_MAPPING, "extra": "x"}]},
        {"mappings": [{key: value for key, value in _MAPPING.items() if key != "source"}]},
        {"mappings": [{**_MAPPING, "old_id": None}]},
        {"refused": [{**_REFUSED, "status": None}]},
        {"rewrites": [{**_REWRITE, "line": True}]},
        {"rewrites": [{**_REWRITE, "line": "3"}]},
        {"rewrites": [{**_REWRITE, "line": None}]},
        {"literals": [{**_LITERAL, "value": 7}]},
        {"deferred": "unifi_wlan.a"},
        {"deferred": [3]},
        {"steps": "tofu plan"},
        {"steps": [[]]},
        {"steps": ["tofu plan"]},
        {"steps": [["tofu", 1]]},
        {"written": 1},
        {"changed_paths": ["notes.txt"], "candidate_digests": [["notes.txt", None]]},
    ],
)
def test_rekey_payload_rejects_every_malformed_shape(overrides: dict[str, object]) -> None:
    """Catches a receipt field of the wrong shape reaching the public contract."""
    with pytest.raises(ValueError, match="^unsupported public outcome payload$"):
        _rekey_outcome(_rekey_payload(**overrides))


def test_rekey_payload_requires_every_section() -> None:
    payload = _rekey_payload()
    del payload["deferred"]

    with pytest.raises(ValueError, match="^unsupported public outcome payload$"):
        _rekey_outcome(payload)


def _read_refused(path: Path, owner_root: Path) -> ReceiptPathError:
    from ubitofu.outcomes import read_receipt_file

    with pytest.raises(ReceiptPathError) as caught:
        read_receipt_file(path, owner_root=owner_root)
    return caught.value


def _private(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    ("kind", "problem", "found"),
    [
        ("symlink", "symlink", 0),
        ("missing", "unreadable", 0),
        ("fifo", "type", 0),
        ("public", "mode", 0o644),
        ("empty", "size", 0),
        ("oversized", "size", 128 * 1024 + 1),
    ],
)
def test_read_receipt_file_names_what_is_wrong_with_the_receipt(
    tmp_path: Path, kind, problem, found
) -> None:
    """Catches a refused baseline receipt rendering as an internal error."""
    receipt = tmp_path / "before.json"
    if kind == "symlink":
        receipt.symlink_to(_private(tmp_path / "target.json", b"{}"))
    elif kind == "fifo":
        os.mkfifo(receipt, 0o600)
    elif kind == "public":
        _private(receipt, b"{}").chmod(0o644)
    elif kind == "empty":
        _private(receipt, b"")
    elif kind == "oversized":
        _private(receipt, b"x" * (128 * 1024 + 1))
    assert _read_refused(receipt, tmp_path) == _refused(
        "input", receipt, receipt, "receipt", problem, tmp_path.stat().st_uid, found
    )


@pytest.mark.parametrize("size", [1, 128 * 1024])
def test_read_receipt_file_accepts_the_smallest_and_largest_receipt(
    tmp_path: Path, size
) -> None:
    from ubitofu.outcomes import read_receipt_file

    receipt = _private(tmp_path / "before.json", b"x" * size)
    assert read_receipt_file(receipt, owner_root=tmp_path) == b"x" * size


def test_read_receipt_file_names_a_foreign_owner(tmp_path: Path, monkeypatch) -> None:
    from ubitofu import outcomes

    receipt = _private(tmp_path / "before.json", b"{}")
    actual_fstat = outcomes.os.fstat

    def foreign(fd):
        values = list(actual_fstat(fd))
        values[4] += 1
        return os.stat_result(values)

    monkeypatch.setattr(outcomes.os, "fstat", foreign)
    uid = tmp_path.stat().st_uid
    assert _read_refused(receipt, tmp_path) == _refused(
        "input", receipt, receipt, "receipt", "owner", uid, uid + 1
    )


def test_read_receipt_file_names_a_symlinked_parent_and_a_file_workdir(tmp_path: Path) -> None:
    uid = tmp_path.stat().st_uid
    (tmp_path / "real").mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(tmp_path / "real", target_is_directory=True)
    receipt = linked / "before.json"
    _private(receipt, b"{}")
    assert _read_refused(receipt, tmp_path) == _refused(
        "input", receipt, linked, "parent", "symlink", uid
    )
    workdir = _private(tmp_path / "module", b"x")
    plain = _private(tmp_path / "before.json", b"{}")
    assert _read_refused(plain, workdir) == _refused(
        "input", plain, workdir, "workdir", "type", uid
    )


@pytest.mark.parametrize(
    "change", ["read_error", "replace", "remove", "parent_mode", "parent_gone"]
)
def test_read_receipt_file_names_what_changed_while_reading(
    tmp_path: Path, monkeypatch, change
) -> None:
    """Catches a receipt or its parent swapped between validation and use."""
    from ubitofu import outcomes

    parent = tmp_path / "in"
    parent.mkdir(mode=0o700)
    receipt = _private(parent / "before.json", b"{}")
    actual_read = outcomes.os.read
    actual_lstat = outcomes.os.lstat
    gone: list[Path] = []
    fired: list[str] = []

    def interfere(fd, size):
        if change == "read_error":
            raise OSError("synthetic read failure")
        if fired:
            return actual_read(fd, size)
        fired.append(change)
        if change == "replace":
            _private(parent / "next.json", b"{}").replace(receipt)
        elif change == "remove":
            receipt.unlink()
        elif change == "parent_mode":
            parent.chmod(0o755)
        else:
            gone.append(parent)
        return actual_read(fd, size)

    def lstat(path):
        if Path(path) in gone:
            raise FileNotFoundError(path)
        return actual_lstat(path)

    monkeypatch.setattr(outcomes.os, "read", interfere)
    monkeypatch.setattr(outcomes.os, "lstat", lstat)
    uid = tmp_path.stat().st_uid
    expected = {
        "read_error": _refused("input", receipt, receipt, "receipt", "unreadable", uid),
        "replace": _refused("input", receipt, receipt, "receipt", "changed", uid),
        "remove": _refused("input", receipt, receipt, "receipt", "changed", uid),
        "parent_mode": _refused("input", receipt, parent, "parent", "changed", uid),
        "parent_gone": _refused("input", receipt, parent, "parent", "changed", uid),
    }[change]
    assert _read_refused(receipt, tmp_path) == expected
