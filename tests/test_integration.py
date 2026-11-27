# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Whole-path integration tests for the 0.10 generation and reconcile cores."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import PurePosixPath

import pytest

from ubitofu.controller_projection import (
    build_controller_snapshot,
    controller_only_imports,
    project_controller_snapshot,
)
from ubitofu.coverage import CoverageReport
from ubitofu.enumerator import enumerate_controller
from ubitofu.file_metadata import inspect_file_metadata
from ubitofu.file_transaction import prepare_transaction
from ubitofu.generate import (
    GeneratedResource,
    GenerateSnapshot,
    render_generate,
    render_generated_resource,
)
from ubitofu.manifest import spec_for_type
from ubitofu.module_index import IndexedImport, ModuleIndex, index_effective_module
from ubitofu.outcomes import decode_receipt, reconcile_outcome, render_json
from ubitofu.reconcile_model import (
    ActionVector,
    ControllerSnapshot,
    DeleteImport,
    DeleteResource,
    LifecyclePolicy,
    ProviderSchema,
    ReasonCode,
    ReconcileSnapshot,
    ResourceChange,
    ResourceObservation,
    SourceAttribute,
    SourceResource,
    parse_opentofu_address,
)
from ubitofu.reconcile_planner import build_reconcile_plan
from ubitofu.reconcile_renderer import render_reconcile
from ubitofu.reconcile_snapshot import _capture_source_files, normalize_reconcile_snapshot
from ubitofu.tofu_json import parse_plan_document, parse_provider_schema
from ubitofu.values import FrozenObject, freeze_value


def _object(value: dict[str, object]) -> FrozenObject:
    frozen = freeze_value(value)
    assert isinstance(frozen, FrozenObject)
    return frozen


def _state_backed_device_deletion(
    tmp_path, *, unrelated_incomparable: bool
):
    mac = "02:00:00:00:00:01"
    source = (
        f'resource "unifi_device" "deleted" {{\n  mac = "{mac}"\n}}\n'
        f'import {{\n  to = unifi_device.deleted\n  id = "{mac}"\n}}\n'
    ).encode()
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    values = {"mac": mac}
    plan = parse_plan_document(
        {
            "format_version": "1.2",
            "errored": False,
            # The refresh lost the device, so only the drift entry still
            # holds what the previous run recorded.
            "prior_state": {"format_version": "1.0", "values": {"root_module": {}}},
            "resource_changes": [
                {
                    "address": "unifi_device.deleted",
                    "mode": "managed",
                    "type": "unifi_device",
                    "name": "deleted",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": values,
                        "after_unknown": {},
                        "before_sensitive": False,
                        "after_sensitive": {},
                    },
                }
            ],
            "resource_drift": [
                {
                    "address": "unifi_device.deleted",
                    "mode": "managed",
                    "type": "unifi_device",
                    "name": "deleted",
                    "change": {
                        "actions": ["delete"],
                        "before": values,
                        "after": None,
                        "after_unknown": {},
                        "before_sensitive": {},
                        "after_sensitive": False,
                    },
                }
            ],
        }
    )
    schema = parse_provider_schema(
        {
            "format_version": "1.0",
            "provider_schemas": {
                "registry.opentofu.org/example/unifi": {
                    "resource_schemas": {
                        "unifi_device": {
                            "block": {
                                "attributes": {
                                    "mac": {"type": "string", "required": True},
                                    "name": {"type": "string", "required": True},
                                }
                            }
                        }
                    }
                }
            },
        }
    )

    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            assert endpoint == "stat/device"
            records: list[dict[str, object]] = [
                {"mac": mac, "name": "forgotten", "adopted": False}
            ]
            if unrelated_incomparable:
                records.append({"mac": "02:00:00:00:00:02", "adopted": True})
            return records

    enumeration = enumerate_controller(
        Controller(),  # type: ignore[arg-type]
        manifest=[spec_for_type("unifi_device")],
        capture_records=True,
    )
    assert [item.import_id for item in enumeration.records] == (
        ["02:00:00:00:00:02"] if unrelated_incomparable else []
    )
    assert [(item.reason, item.count) for item in enumeration.accepted_exclusions] == [
        ("unadopted_device", 1)
    ]
    controller = build_controller_snapshot(
        records=tuple(
            (
                record.resource_type,
                record.import_id,
                {key: value for key, value in record.raw.items},
            )
            for record in enumeration.records
        ),
        covered_resource_types=tuple(enumeration.covered_resource_types),
        name_hints={
            (target.resource_type, target.import_id): target.name_hint
            for target in enumeration.targets
        },
    )
    projection = project_controller_snapshot(
        plan=plan,
        controller=controller,
        schema=schema,
    )
    normalized = normalize_reconcile_snapshot(
        plan=plan,
        schema=schema,
        live=projection,
        module=module,
    )
    snapshot = _capture_source_files(normalized, tmp_path)
    reconcile_plan = build_reconcile_plan(snapshot)
    preview = render_reconcile(snapshot=snapshot, plan=reconcile_plan)
    return reconcile_plan, preview


def test_state_backed_unadopted_device_deletion_removes_native_resource_and_import(
    tmp_path,
) -> None:
    plan, preview = _state_backed_device_deletion(
        tmp_path, unrelated_incomparable=False
    )

    assert plan.blocked is False
    assert [type(edit) for edit in plan.edits] == [DeleteImport, DeleteResource]
    assert preview.changed_paths == (PurePosixPath("main.tf"),)
    assert len(preview.files) == 1
    candidate = preview.files[0].candidate
    assert candidate is not None
    assert b'unifi_device" "deleted' not in candidate
    assert b"import {" not in candidate


def test_unrelated_local_blocker_retains_device_deletion_reason_but_suppresses_writes(
    tmp_path,
) -> None:
    plan, preview = _state_backed_device_deletion(
        tmp_path, unrelated_incomparable=True
    )

    assert plan.blocked is True
    assert plan.edits == ()
    assert {decision.reason for decision in plan.decisions} == {
        ReasonCode.CONTROLLER_RESOURCE_DELETED,
        ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
    }
    assert preview.changed_paths == ()
    assert preview.files == ()


_OBJECT_ID = "6a9d37ad3346f05e9f31f324"
_UUID = "be351093-c3ce-4de3-a7f5-b03486a68206"
_ZONE_SCHEMA = {
    "format_version": "1.0",
    "provider_schemas": {
        "registry.opentofu.org/example/unifi": {
            "resource_schemas": {
                "unifi_firewall_zone": {
                    "block": {
                        "attributes": {
                            "id": {"type": "string", "computed": True},
                            "name": {"type": "string", "required": True},
                            "network_ids": {"type": ["list", "string"], "optional": True},
                        }
                    }
                }
            }
        }
    },
}


def _zone_change(actions, before, after):
    return {
        "address": "unifi_firewall_zone.iot",
        "mode": "managed",
        "type": "unifi_firewall_zone",
        "name": "iot",
        "change": {
            "actions": actions,
            "before": before,
            "after": after,
            "after_unknown": {"id": True} if after is not None and "id" not in after else {},
            "before_sensitive": {} if before is not None else False,
            "after_sensitive": {} if after is not None else False,
        },
    }


def _reconcile_zone(tmp_path, plan_document):
    source = (
        b'resource "unifi_firewall_zone" "iot" {\n'
        b'  name        = "iot"\n'
        b'  network_ids = ["6a9d37ad3346f05e9f31f325"]\n'
        b"}\n"
    )
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    plan = parse_plan_document(plan_document)
    schema = parse_provider_schema(_ZONE_SCHEMA)
    controller = build_controller_snapshot(
        records=(
            (
                "unifi_firewall_zone",
                _UUID,
                {"_id": _UUID, "name": "iot", "network_ids": [], "default_zone": False},
            ),
        ),
        covered_resource_types=("unifi_firewall_zone",),
        name_hints={("unifi_firewall_zone", _UUID): "iot"},
    )
    projection = project_controller_snapshot(plan=plan, controller=controller, schema=schema)
    # What the provider reads back when the unmanaged zone is imported.
    reads = {
        address: _object({"id": import_id, "name": "iot", "network_ids": []})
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
    preview = render_reconcile(snapshot=snapshot, plan=reconcile_plan)
    return reconcile_plan, preview


def _zone_state(values):
    return {
        "format_version": "1.0",
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "unifi_firewall_zone.iot",
                        "mode": "managed",
                        "type": "unifi_firewall_zone",
                        "name": "iot",
                        "values": values,
                        "sensitive_values": {},
                    }
                ]
            }
        },
    }


def _assert_re_key_receipt(preview, addresses):
    outcome = reconcile_outcome(preview)
    raw = render_json(outcome)
    assert decode_receipt(raw).outcome == outcome
    items = json.loads(raw)["outcome"]["items"]
    assert sorted(
        (item["address"], item["severity"])
        for item in items
        if item["reason_code"] == "controller_id_changed"
    ) == [(address, "blocking") for address in addresses]
    assert "reconciliation_blocked" in {item["reason_code"] for item in items}
    assert outcome.blocked is True


def test_re_keyed_controller_object_blocks_instead_of_appending_a_duplicate(tmp_path):
    managed = {"id": _OBJECT_ID, "name": "iot", "network_ids": ["6a9d37ad3346f05e9f31f325"]}
    planned = {"name": "iot", "network_ids": ["6a9d37ad3346f05e9f31f325"]}
    plan, preview = _reconcile_zone(
        tmp_path,
        {
            "format_version": "1.2",
            "errored": False,
            "prior_state": {"format_version": "1.0", "values": {"root_module": {}}},
            "resource_changes": [_zone_change(["create"], None, planned)],
            "resource_drift": [_zone_change(["delete"], managed, None)],
        },
    )

    assert plan.blocked is True
    assert plan.edits == ()
    assert [(item.address.absolute, item.reason) for item in plan.decisions] == [
        ("unifi_firewall_zone.iot", ReasonCode.CONTROLLER_ID_CHANGED),
        ("unifi_firewall_zone.iot_2", ReasonCode.CONTROLLER_ID_CHANGED),
    ]
    assert preview.changed_paths == ()
    _assert_re_key_receipt(preview, ["unifi_firewall_zone.iot", "unifi_firewall_zone.iot_2"])


def test_provider_re_homed_id_blocks_capture_of_upgrade_damage(tmp_path):
    managed = {"id": _OBJECT_ID, "name": "iot", "network_ids": ["6a9d37ad3346f05e9f31f325"]}
    # Without the id change, reconcile would try to capture this rewritten
    # reference as a UI edit.
    refreshed = {
        "id": _UUID,
        "name": "iot",
        "network_ids": ["f81d4fae-7dec-41d0-a765-00a0c91e6bf6"],
    }
    plan, preview = _reconcile_zone(
        tmp_path,
        {
            "format_version": "1.2",
            "errored": False,
            "prior_state": _zone_state(refreshed),
            "resource_changes": [
                _zone_change(
                    ["update"],
                    refreshed,
                    {**refreshed, "network_ids": ["6a9d37ad3346f05e9f31f325"]},
                )
            ],
            "resource_drift": [_zone_change(["update"], managed, refreshed)],
        },
    )

    assert plan.blocked is True
    assert plan.edits == ()
    assert [(item.address.absolute, item.reason) for item in plan.decisions] == [
        ("unifi_firewall_zone.iot", ReasonCode.CONTROLLER_ID_CHANGED),
    ]
    assert preview.changed_paths == ()
    _assert_re_key_receipt(preview, ["unifi_firewall_zone.iot"])


def test_generation_snapshot_renders_secret_safe_module_and_commits_once(tmp_path):
    secret = "plain-controller-passphrase"
    address = "unifi_network.generated"
    schema = _object(
        {
            "block": {
                "attributes": {
                    "name": {"type": "string", "required": True},
                    "x_passphrase": {"type": "string", "optional": True},
                }
            }
        }
    )
    snapshot = GenerateSnapshot(
        controller=ControllerSnapshot((), ("unifi_network",), "a" * 64),
        schema=ProviderSchema((("unifi_network", schema),)),
        module=ModuleIndex((), (), (), (), ()),
        imports=(IndexedImport(address, "network-id", PurePosixPath("imports.tf")),),
        variables=(),
        coverage=(),
        coverage_report=CoverageReport(),
        source_identities=(),
        resources=(
            GeneratedResource(
                address,
                "unifi_network",
                "generated",
                _object({"name": "generated", "x_passphrase": secret}),
            ),
        ),
    )

    preview = render_generate(snapshot)
    assert preview.blocked is False
    assert secret.encode() not in b"".join(
        file.candidate or b"" for file in preview.candidates
    )
    transaction = prepare_transaction(workdir=tmp_path, files=preview.candidates)
    transaction.commit()

    generated = (tmp_path / "generated.tf").read_bytes()
    assert b'resource "unifi_network" "generated"' in generated
    assert b"ignore_changes" in generated
    assert (tmp_path / "imports.tf").is_file()
    assert (tmp_path / "COVERAGE.md").is_file()


def test_reconcile_snapshot_plans_renders_and_commits_live_scalar_change(tmp_path):
    source = b'resource "unifi_network" "lan" {\n  vlan = 10\n}\n'
    path = tmp_path / "main.tf"
    path.write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    identity = inspect_file_metadata(
        path, relative_path=PurePosixPath("main.tf")
    ).identity
    address = parse_opentofu_address("unifi_network.lan")
    base = _object({"vlan": 10})
    live = _object({"vlan": 20})
    committed = SourceResource(
        address,
        identity,
        source.rstrip(b"\n"),
        base,
        (SourceAttribute(("vlan",), b"vlan = 10", b"10", True),),
    )
    observation = ResourceObservation(
        address=address,
        committed=committed,
        base=base,
        desired=base,
        live=live,
        change=ResourceChange(
            address,
            ActionVector.UPDATE,
            live,
            base,
            FrozenObject(()),
        ),
        lifecycle=LifecyclePolicy(False, "capture"),
        collection_identities=(),
        fresh_present=True,
        fresh=live,
        import_id="network-id",
    )
    snapshot = ReconcileSnapshot((observation,), module, (identity,), "b" * 64)

    plan = build_reconcile_plan(snapshot)
    preview = render_reconcile(snapshot=snapshot, plan=plan)

    assert plan.blocked is False
    assert preview.valid is True
    assert preview.changed_paths == (PurePosixPath("main.tf"),)
    assert preview.candidate_digests == (
        (PurePosixPath("main.tf"), hashlib.sha256(preview.files[0].candidate or b"").hexdigest()),
    )
    transaction = prepare_transaction(workdir=tmp_path, files=preview.files)
    transaction.commit()
    assert b"vlan = 20" in path.read_bytes()


@pytest.mark.skipif(shutil.which("tofu") is None, reason="OpenTofu is unavailable")
def test_controller_deletion_commits_resource_and_import_removal_that_tofu_112_validates(
    tmp_path,
):
    source = (
        b'terraform { required_version = ">= 1.12.0" }\n'
        b'resource "terraform_data" "deleted" { input = "synthetic" }\n'
        b'import { to = terraform_data.deleted id = "synthetic-id" }\n'
    )
    path = tmp_path / "main.tf"
    path.write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    identity = inspect_file_metadata(path, relative_path=PurePosixPath("main.tf")).identity
    address = parse_opentofu_address("terraform_data.deleted")
    values = _object({"input": "synthetic"})
    committed = SourceResource(
        address,
        identity,
        b'resource "terraform_data" "deleted" { input = "synthetic" }',
        values,
        (SourceAttribute(("input",), b'input = "synthetic"', b'"synthetic"', True),),
    )
    observation = ResourceObservation(
        address=address,
        committed=committed,
        base=values,
        desired=values,
        live=None,
        change=ResourceChange(address, ActionVector.CREATE, None, values, FrozenObject(())),
        lifecycle=LifecyclePolicy(False, "capture"),
        collection_identities=(),
        fresh_present=False,
    )
    snapshot = ReconcileSnapshot((observation,), module, (identity,), "c" * 64)

    plan = build_reconcile_plan(snapshot)
    preview = render_reconcile(snapshot=snapshot, plan=plan)
    prepare_transaction(workdir=tmp_path, files=preview.files).commit()

    retained = path.read_bytes()
    assert b'terraform_data" "deleted' not in retained
    assert b"import {" not in retained
    version = subprocess.run(
        ["tofu", "version"], check=True, capture_output=True, text=True
    ).stdout
    assert version.startswith("OpenTofu v1.12.")
    validated = subprocess.run(
        ["tofu", "validate", "-no-color"], cwd=tmp_path, capture_output=True, text=True
    )
    assert validated.returncode == 0, validated.stdout + validated.stderr


# What provider 0.114.0 declares for part of unifi_network, and what it read
# when the default network of a Network 10.6.109 site was imported: nulls,
# an empty string and empty lists among the set values.
_NETWORK_SCHEMA = {
    "format_version": "1.0",
    "provider_schemas": {"registry.opentofu.org/jamesbraid/unifi": {"resource_schemas": {
        "unifi_network": {"block": {"attributes": {
            "id": {"type": "string", "computed": True},
            "site": {"type": "string", "optional": True, "computed": True},
            "name": {"type": "string", "required": True},
            "subnet": {"type": "string", "optional": True},
            "ipv6_ra_preferred_lifetime": {
                "type": "string", "optional": True, "computed": True,
            },
            "ipv6_pd_prefixid": {"type": "string", "optional": True, "computed": True},
            "firewall_zone_id": {"type": "string", "optional": True, "computed": True},
            "ip_aliases": {"type": ["list", "string"], "optional": True, "computed": True},
            "dhcp_relay": {
                "nested_type": {"nesting_mode": "single", "attributes": {
                    "enabled": {"type": "bool", "optional": True, "computed": True},
                    "servers": {"type": ["list", "string"], "optional": True},
                }},
                "optional": True,
                "computed": True,
            },
        }}},
    }}},
}
_NETWORK_READ = {
    "id": "6b0902c57feee28e7fb5506b",
    "site": "zyyt2i9w",
    "name": "Default",
    "subnet": "192.168.1.1/24",
    "ipv6_ra_preferred_lifetime": "4h0m0s",
    "ipv6_pd_prefixid": "",
    "firewall_zone_id": None,
    "ip_aliases": [],
    "dhcp_relay": {"enabled": False, "servers": None},
}


def test_reconcile_appends_the_bytes_generate_renders_for_the_same_read(tmp_path):
    (tmp_path / "main.tf").write_bytes(b"terraform {}\n")
    module = index_effective_module(workdir=tmp_path)
    schema = parse_provider_schema(_NETWORK_SCHEMA)
    plan = parse_plan_document(
        {"format_version": "1.2", "errored": False, "resource_changes": []}
    )
    controller = build_controller_snapshot(
        records=(("unifi_network", _NETWORK_READ["id"], {"_id": _NETWORK_READ["id"]}),),
        covered_resource_types=("unifi_network",),
        name_hints={("unifi_network", _NETWORK_READ["id"]): "Default"},
    )
    address = parse_opentofu_address("unifi_network.default")
    projection = project_controller_snapshot(
        plan=plan,
        controller=controller,
        schema=schema,
        reads={address: _object(_NETWORK_READ)},
    )
    snapshot = _capture_source_files(
        normalize_reconcile_snapshot(plan=plan, schema=schema, live=projection, module=module),
        tmp_path,
    )
    preview = render_reconcile(snapshot=snapshot, plan=build_reconcile_plan(snapshot))
    [appended] = preview.files

    generated, _ = render_generated_resource(
        GeneratedResource(address.absolute, "unifi_network", "default", _object(_NETWORK_READ)),
        dict(schema.resources)["unifi_network"],
    )

    assert generated == (
        b'resource "unifi_network" "default" {\n'
        b"  dhcp_relay                 = {\n"
        b"    enabled = false,\n"
        b"  }\n"
        b'  ipv6_ra_preferred_lifetime = "4h0m0s"\n'
        b'  name                       = "Default"\n'
        b'  site                       = "zyyt2i9w"\n'
        b'  subnet                     = "192.168.1.1/24"\n'
        b"}\n"
    )
    assert appended.candidate == (
        b"# ubitofu: reconcile-preview v1\n\n"
        + generated
        + b'import {\n  to = unifi_network.default\n  id = "6b0902c57feee28e7fb5506b"\n}\n'
    )
