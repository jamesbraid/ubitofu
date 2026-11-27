# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Reconcile over plans OpenTofu 1.12 wrote against a live controller.

Except rehomed_noop, which its test explains, each fixture under
fixtures/reconcile/refresh is a refreshed `tofu show -json`
of one firewall group the previous run applied as "lab-hosts", captured from
the pinned seeded controller and the pinned provider after the controller API
renamed, deleted or recreated it the way the UI would. Only the controller
URL, password, site name and timestamp were scrubbed. The records file beside
each plan is what the controller returned for the same collection right after.

These pin the property hand-written plans got wrong: `prior_state` is the
refresh, so the previous run's values are only in `resource_drift`.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

import pytest

from ubitofu.controller_projection import (
    build_controller_snapshot,
    controller_only_imports,
    project_controller_snapshot,
)
from ubitofu.module_index import index_effective_module
from ubitofu.reconcile_model import Disposition, ReasonCode, ReconcilePlan, UpdateScalar
from ubitofu.reconcile_planner import build_reconcile_plan
from ubitofu.reconcile_renderer import ReconcilePreview, render_reconcile
from ubitofu.reconcile_snapshot import _capture_source_files, normalize_reconcile_snapshot
from ubitofu.tofu_json import parse_plan_document, parse_provider_schema
from ubitofu.values import FrozenObject

_FIXTURES = Path(__file__).parent / "fixtures" / "reconcile" / "refresh"
_ADDRESS = "unifi_firewall_group.lab"


def _load(name: str) -> object:
    return json.loads((_FIXTURES / name).read_text(encoding="utf-8"))


def _hcl(name: str = "lab-hosts") -> bytes:
    return (
        'resource "unifi_firewall_group" "lab" {\n'
        f'  name    = "{name}"\n'
        '  type    = "address-group"\n'
        '  members = ["10.0.0.10", "10.0.0.11"]\n'
        "}\n"
    ).encode()


def _reconcile(
    tmp_path: Path,
    shape: str,
    source: bytes,
    resource_type: str = "unifi_firewall_group",
) -> tuple[ReconcilePlan, ReconcilePreview]:
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    plan = parse_plan_document(_load(f"{shape}.plan.json"))
    schema = parse_provider_schema(_load("schema.json"))
    records = _load(f"{shape}.records.json")
    assert isinstance(records, list)
    controller = build_controller_snapshot(
        records=tuple((resource_type, record["_id"], record) for record in records),
        covered_resource_types=(resource_type,),
        name_hints={(resource_type, record["_id"]): record["name"] for record in records},
    )
    projection = project_controller_snapshot(plan=plan, controller=controller, schema=schema)
    # An unmanaged record is read through a provider import. The previous
    # run's read of the same group stands in for it, under the record's id.
    previous = {address.absolute: values for address, values in plan.previous_run_state.resources}
    reads = {
        address: FrozenObject(
            tuple(sorted({**dict(previous[_ADDRESS].items), "id": import_id}.items()))
        )
        for address, import_id in controller_only_imports(projection, plan)
    }
    projection = project_controller_snapshot(
        plan=plan, controller=controller, schema=schema, reads=reads
    )
    normalized = normalize_reconcile_snapshot(
        plan=plan, schema=schema, live=projection, module=module
    )
    snapshot = _capture_source_files(normalized, tmp_path)
    reconcile_plan = build_reconcile_plan(snapshot)
    return reconcile_plan, render_reconcile(snapshot=snapshot, plan=reconcile_plan)


def _decisions(plan: ReconcilePlan) -> dict[str, tuple[Disposition, ReasonCode]]:
    return {
        decision.address.absolute: (decision.disposition, decision.reason)
        for decision in plan.decisions
    }


@pytest.mark.parametrize("shape", ["ui_edit", "conflict"])
def test_captured_drift_plans_carry_the_previous_run_only_in_resource_drift(shape):
    raw = _load(f"{shape}.plan.json")
    assert isinstance(raw, dict)
    [prior] = raw["prior_state"]["values"]["root_module"]["resources"]
    [drift] = raw["resource_drift"]

    assert prior["values"]["name"] == "lab-servers"
    assert drift["change"]["before"]["name"] == "lab-hosts"
    assert drift["change"]["after"] == prior["values"]

    plan = parse_plan_document(raw)
    [(_, previous)] = plan.previous_run_state.resources
    [(_, live)] = plan.plan_time_live
    assert live is not None
    assert dict(previous.items)["name"] == "lab-hosts"
    assert dict(live.items)["name"] == "lab-servers"


def test_captured_controller_deletion_is_absent_from_prior_state():
    raw = _load("deleted.plan.json")
    assert isinstance(raw, dict)
    # OpenTofu omits prior_state entirely once the refresh leaves it empty.
    assert "prior_state" not in raw
    assert [item["change"]["actions"] for item in raw["resource_drift"]] == [["delete"]]

    plan = parse_plan_document(raw)

    assert plan.refreshed_state.resources == ()
    assert [address.absolute for address, _ in plan.previous_run_state.resources] == [
        _ADDRESS
    ]
    assert [(address.absolute, live) for address, live in plan.plan_time_live] == [
        (_ADDRESS, None)
    ]


def test_in_sync_site_stays_a_no_op(tmp_path):
    plan, preview = _reconcile(tmp_path, "insync", _hcl())

    assert _decisions(plan) == {_ADDRESS: (Disposition.NO_CHANGE, ReasonCode.NO_CHANGE)}
    assert plan.blocked is False
    assert preview.changed_paths == ()


def test_ui_edit_is_captured_into_hcl_instead_of_reverted(tmp_path):
    plan, preview = _reconcile(tmp_path, "ui_edit", _hcl())

    assert _decisions(plan) == {
        _ADDRESS: (Disposition.CAPTURE_LIVE, ReasonCode.LIVE_ONLY_CHANGE)
    }
    assert plan.blocked is False
    assert [type(edit) for edit in plan.edits] == [UpdateScalar]
    [candidate] = [item.candidate for item in preview.files]
    assert candidate == _hcl("lab-servers")


def test_code_and_ui_edits_to_the_same_field_conflict(tmp_path):
    plan, preview = _reconcile(tmp_path, "conflict", _hcl("lab-clients"))

    assert _decisions(plan) == {
        _ADDRESS: (Disposition.CONFLICT, ReasonCode.CONCURRENT_VALUE_CONFLICT)
    }
    [decision] = plan.decisions
    assert decision.conflict_paths == (("name",),)
    assert plan.edits == ()
    assert preview.changed_paths == ()


def test_controller_deletion_is_classified_not_planned_as_a_create(tmp_path):
    plan, preview = _reconcile(tmp_path, "deleted", _hcl())

    assert _decisions(plan) == {
        _ADDRESS: (Disposition.ATTENTION, ReasonCode.CONTROLLER_RESOURCE_DELETED)
    }
    assert plan.edits == ()
    assert preview.changed_paths == ()


def test_recreated_object_with_a_new_id_blocks_as_a_re_key(tmp_path):
    plan, preview = _reconcile(tmp_path, "rekeyed", _hcl())

    assert _decisions(plan) == {
        _ADDRESS: (Disposition.ATTENTION, ReasonCode.CONTROLLER_ID_CHANGED),
        "unifi_firewall_group.lab_hosts": (
            Disposition.ATTENTION,
            ReasonCode.CONTROLLER_ID_CHANGED,
        ),
    }
    assert plan.blocked is True
    assert plan.edits == ()
    assert preview.changed_paths == ()


def test_id_change_under_a_no_op_plan_still_blocks(tmp_path):
    # A provider that re-homes an object onto a new id on Read plans a no-op:
    # the human plan says "No changes" and only the drift entry, in its values
    # and its identity, still shows the old id. The shape is what OpenTofu
    # 1.12 wrote against such a provider build, moved onto a type ubitofu
    # manages.
    source = (
        b'resource "unifi_firewall_zone" "internal" {\n'
        b'  name        = "internal"\n'
        b'  network_ids = ["6a9d37ad3346f05e9f31f325"]\n'
        b"}\n"
    )
    plan, preview = _reconcile(
        tmp_path, "rehomed_noop", source, resource_type="unifi_firewall_zone"
    )

    assert _decisions(plan) == {
        "unifi_firewall_zone.internal": (
            Disposition.ATTENTION,
            ReasonCode.CONTROLLER_ID_CHANGED,
        ),
    }
    assert plan.blocked is True
    assert plan.edits == ()
    assert preview.changed_paths == ()


def test_first_run_from_an_empty_module_appends_what_the_controller_holds(tmp_path):
    # OpenTofu writes neither prior_state nor resource_changes when the module
    # configures nothing and the state holds nothing.
    raw = _load("empty.plan.json")
    assert isinstance(raw, dict)
    assert "resource_changes" not in raw
    assert "prior_state" not in raw
    (tmp_path / "main.tf").write_bytes(b"")
    module = index_effective_module(workdir=tmp_path)
    plan = parse_plan_document(raw)
    schema = parse_provider_schema(_load("schema.json"))
    records = _load("insync.records.json")
    assert isinstance(records, list)
    controller = build_controller_snapshot(
        records=tuple(("unifi_firewall_group", record["_id"], record) for record in records),
        covered_resource_types=("unifi_firewall_group",),
        name_hints={("unifi_firewall_group", record["_id"]): record["name"] for record in records},
    )
    # The provider's read of the same group, from the plan that managed it.
    insync = parse_plan_document(_load("insync.plan.json"))
    [(_, read)] = insync.refreshed_state.resources
    [(address, _)] = controller_only_imports(
        project_controller_snapshot(plan=plan, controller=controller, schema=schema), plan
    )
    projection = project_controller_snapshot(
        plan=plan, controller=controller, schema=schema, reads={address: read}
    )
    snapshot = _capture_source_files(
        normalize_reconcile_snapshot(plan=plan, schema=schema, live=projection, module=module),
        tmp_path,
    )

    reconcile_plan = build_reconcile_plan(snapshot)

    assert _decisions(reconcile_plan) == {
        "unifi_firewall_group.lab_hosts": (Disposition.APPEND, ReasonCode.LIVE_RESOURCE_NEW),
    }
    assert reconcile_plan.blocked is False
    preview = render_reconcile(snapshot=snapshot, plan=reconcile_plan)
    assert preview.changed_paths == (PurePosixPath("reconciled_new.tf"),)
