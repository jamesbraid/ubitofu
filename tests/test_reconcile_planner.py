# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import json
from dataclasses import replace
from pathlib import PurePosixPath

import pytest

from ubitofu.module_index import IndexedReference, ModuleIndex, index_effective_module
from ubitofu.reconcile_model import (
    ActionVector,
    AddAttribute,
    AppendImport,
    AppendResource,
    CollectionIdentityPolicy,
    DeleteImport,
    DeleteResource,
    Disposition,
    FileIdentity,
    InvalidSnapshot,
    LifecyclePolicy,
    ReasonCode,
    ReconcileSnapshot,
    RemoveAttribute,
    ResourceChange,
    ResourceObservation,
    SecretChangeFact,
    SecretChangeKind,
    SourceAnchor,
    SourceAttribute,
    SourceResource,
    UpdateScalar,
    parse_opentofu_address,
)
from ubitofu.reconcile_planner import build_reconcile_plan
from ubitofu.values import FrozenObject, freeze_value


def _object(value):
    if value is None:
        return None
    frozen = freeze_value(value)
    assert isinstance(frozen, FrozenObject)
    return frozen


def _source(address, attributes, *, path="main.tf", source_attributes=None):
    identity = FileIdentity(
        PurePosixPath(path), 1, 2, 0o100644, 3, 4, 10, 11, "a" * 64
    )
    if source_attributes is None:
        source_attributes = tuple(
            SourceAttribute(
                (name,),
                f"{name} = {json.dumps(value)}".encode(),
                json.dumps(value, sort_keys=True, separators=(",", ":")).encode(),
                True,
            )
            for name, value in sorted((attributes or {}).items())
        )
    return SourceResource(
        address,
        identity,
        b'resource "synthetic" "x" {}',
        _object(attributes),
        source_attributes,
    )


def _observation(
    *,
    base,
    desired,
    live,
    committed=True,
    action=ActionVector.UPDATE,
    resource_type="unifi_network",
    suffix="lan",
    lifecycle=None,
    identities=(),
    path="main.tf",
    blockers=(),
    secret_changes=(),
):
    address = parse_opentofu_address(f"{resource_type}.{suffix}")
    change = None
    if action is not None:
        change = ResourceChange(
            address,
            action,
            _object(live),
            _object(desired),
            _object({}),
        )
    return ResourceObservation(
        address,
        _source(address, desired or base or {}, path=path) if committed else None,
        _object(base),
        _object(desired),
        _object(live),
        change,
        lifecycle or LifecyclePolicy(False, "attention"),
        identities,
        blockers,
        secret_changes=secret_changes,
    )


def _plan(observation):
    return build_reconcile_plan(
        ReconcileSnapshot((observation,), ModuleIndex((), (), (), (), ()), (), "digest")
    )


@pytest.mark.parametrize(
    ("base", "desired", "live", "disposition", "reason"),
    [
        (1, 1, 1, Disposition.NO_CHANGE, ReasonCode.NO_CHANGE),
        (1, 2, 1, Disposition.PRESERVE_CODE, ReasonCode.CODE_ONLY_CHANGE),
        (1, 1, 2, Disposition.CAPTURE_LIVE, ReasonCode.LIVE_ONLY_CHANGE),
        (1, 2, 2, Disposition.NO_CHANGE, ReasonCode.CONCURRENT_CHANGE_CONVERGED),
        (1, 2, 3, Disposition.CONFLICT, ReasonCode.CONCURRENT_VALUE_CONFLICT),
    ],
)
def test_complete_scalar_three_way_table(base, desired, live, disposition, reason):
    decision = _plan(
        _observation(
            base={"vlan": base}, desired={"vlan": desired}, live={"vlan": live}
        )
    ).decisions[0]

    assert (decision.disposition, decision.reason) == (disposition, reason)
    if disposition is Disposition.CAPTURE_LIVE:
        assert len(decision.edits) == 1
        assert isinstance(decision.edits[0], UpdateScalar)
        assert decision.edits[0].anchor.attribute_path == ("vlan",)
    if disposition is Disposition.CONFLICT:
        assert decision.source_path == PurePosixPath("main.tf")
        assert decision.conflict_paths == (("vlan",),)


def test_unknown_path_is_suppressed_before_normal_comparison():
    observation = _observation(base={"runtime": 1}, desired={"runtime": 2}, live={"runtime": 3})
    assert observation.change is not None
    observation = ResourceObservation(
        observation.address,
        observation.committed,
        observation.base,
        observation.desired,
        observation.live,
        ResourceChange(
            observation.address,
            ActionVector.UPDATE,
            observation.live,
            observation.desired,
            _object({"runtime": True}),
        ),
        observation.lifecycle,
        observation.collection_identities,
    )

    decision = _plan(observation).decisions[0]

    assert decision.disposition is Disposition.NO_CHANGE
    assert decision.reason is ReasonCode.COMPUTED_OR_UNKNOWN


def test_secret_shaped_path_is_suppressed_without_value_in_edits_or_messages():
    decision = _plan(
        _observation(
            base={"passphrase": "synthetic-old"},
            desired={"passphrase": None},
            live={"passphrase": "synthetic-new"},
        )
    ).decisions[0]

    assert decision.disposition is Disposition.NO_CHANGE
    assert decision.reason is ReasonCode.SECRET_SUPPRESSED
    assert "synthetic-new" not in repr(decision)


def test_detectable_concurrent_secret_divergence_blocks_without_an_edit():
    fact = SecretChangeFact(("passphrase",), SecretChangeKind.CONFLICT, True)
    decision = _plan(_observation(
        base={"name": "wifi"}, desired={"name": "wifi"}, live={"name": "wifi"},
        resource_type="unifi_wlan", suffix="wifi", secret_changes=(fact,),
    )).decisions[0]

    assert decision.disposition is Disposition.CONFLICT
    assert decision.reason is ReasonCode.CONCURRENT_SECRET_CONFLICT
    assert decision.edits == ()
    assert decision.conflict_paths == (("passphrase",),)


def test_detectable_live_only_secret_change_is_uncapturable_attention():
    fact = SecretChangeFact(("passphrase",), SecretChangeKind.LIVE_ONLY, True)
    decision = _plan(_observation(
        base={"name": "wifi"}, desired={"name": "wifi"}, live={"name": "wifi"},
        resource_type="unifi_wlan", suffix="wifi", secret_changes=(fact,),
    )).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.LIVE_SECRET_CHANGE_UNCAPTURABLE
    assert decision.edits == ()


@pytest.mark.parametrize("kind", [SecretChangeKind.CONFLICT, SecretChangeKind.LIVE_ONLY])
def test_incomparable_live_secret_observation_is_typed_attention(kind):
    fact = SecretChangeFact(("passphrase_wo",), kind, False)
    decision = _plan(_observation(
        base={"name": "wifi"}, desired={"name": "wifi"}, live={"name": "wifi"},
        resource_type="unifi_wlan", suffix="wifi", secret_changes=(fact,),
    )).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.INCOMPARABLE_SECRET_OBSERVATION
    assert decision.edits == ()


def test_incomparable_secret_values_are_not_reported_as_converged():
    fact = SecretChangeFact(("passphrase_wo",), SecretChangeKind.CONVERGED, False)
    decision = _plan(_observation(
        base={"name": "wifi"}, desired={"name": "wifi"}, live={"name": "wifi"},
        resource_type="unifi_wlan", suffix="wifi", secret_changes=(fact,),
    )).decisions[0]

    assert decision.disposition is Disposition.NO_CHANGE
    assert decision.reason is ReasonCode.SECRET_SUPPRESSED


@pytest.mark.parametrize("kind", [SecretChangeKind.CODE_ONLY, SecretChangeKind.CONVERGED])
def test_code_only_and_converged_secret_changes_remain_allowed(kind):
    fact = SecretChangeFact(("passphrase",), kind, True)
    decision = _plan(_observation(
        base={"name": "wifi"}, desired={"name": "wifi"}, live={"name": "wifi"},
        resource_type="unifi_wlan", suffix="wifi", secret_changes=(fact,),
    )).decisions[0]

    expected = (
        (Disposition.PRESERVE_CODE, ReasonCode.CODE_ONLY_CHANGE)
        if kind is SecretChangeKind.CODE_ONLY
        else (Disposition.NO_CHANGE, ReasonCode.CONCURRENT_CHANGE_CONVERGED)
    )
    assert (decision.disposition, decision.reason) == expected


def test_absent_and_null_are_distinct_values():
    decision = _plan(
        _observation(base={}, desired={"vlan": None}, live={})
    ).decisions[0]

    assert decision.disposition is Disposition.PRESERVE_CODE
    assert decision.reason is ReasonCode.CODE_ONLY_CHANGE


@pytest.mark.parametrize(
    ("committed", "base", "desired", "live", "action", "disposition", "reason"),
    [
        (True, None, {"name": "lan"}, None, ActionVector.CREATE,
         Disposition.PRESERVE_CODE, ReasonCode.PENDING_CREATE),
        (False, {"name": "lan"}, None, {"name": "lan"}, ActionVector.DELETE,
         Disposition.PRESERVE_CODE, ReasonCode.PENDING_DELETE),
        (False, {"name": "lan"}, None, {"name": "lan"}, ActionVector.FORGET,
         Disposition.PRESERVE_CODE, ReasonCode.PENDING_FORGET),
        (False, {"name": "lan"}, None, {"name": "lan"}, None,
         Disposition.ATTENTION, ReasonCode.STATE_ORPHANED),
        (True, None, {"name": "lan"}, None, None,
         Disposition.ATTENTION, ReasonCode.COMMITTED_NOT_IN_STATE),
        (True, {"name": "lan"}, {"name": "lan"}, None, ActionVector.CREATE,
         Disposition.ATTENTION, ReasonCode.CONTROLLER_RESOURCE_DELETED),
    ],
)
def test_resource_existence_table(
    committed, base, desired, live, action, disposition, reason
):
    decision = _plan(
        _observation(
            committed=committed,
            base=base,
            desired=desired,
            live=live,
            action=action,
        )
    ).decisions[0]

    assert (decision.disposition, decision.reason) == (disposition, reason)


@pytest.mark.parametrize(
    ("fresh_present", "disposition", "reason"),
    [
        (False, Disposition.NO_CHANGE, ReasonCode.CONCURRENT_CHANGE_CONVERGED),
        (None, Disposition.ATTENTION, ReasonCode.STATE_ORPHANED),
        (True, Disposition.ATTENTION, ReasonCode.STATE_ORPHANED),
    ],
)
def test_removal_from_code_and_controller_converges_only_when_both_agree(
    fresh_present, disposition, reason
):
    # Only a drift entry still names this address: the code dropped it, the
    # refresh found it gone, and the plan has nothing left to do with it.
    observation = replace(
        _observation(
            committed=False, base={"name": "lan"}, desired=None, live=None, action=None
        ),
        fresh_present=fresh_present,
    )

    decision = _plan(observation).decisions[0]

    assert (decision.disposition, decision.reason) == (disposition, reason)


def test_removal_from_code_conflicts_with_a_controller_edit():
    decision = _plan(
        _observation(
            committed=False,
            base={"name": "lan"},
            desired=None,
            live={"name": "renamed"},
            action=ActionVector.DELETE,
        )
    ).decisions[0]

    assert (decision.disposition, decision.reason) == (
        Disposition.CONFLICT,
        ReasonCode.DELETE_MODIFY_CONFLICT,
    )


def test_new_live_resource_appends_typed_resource_and_import_intents():
    decision = _plan(
        _observation(
            committed=False,
            base=None,
            desired={"id": "synthetic-id", "name": "new"},
            live={"id": "synthetic-id", "name": "new"},
            action=ActionVector.NOOP,
            suffix="new",
        )
    ).decisions[0]

    assert decision.disposition is Disposition.APPEND
    assert decision.reason is ReasonCode.LIVE_RESOURCE_NEW
    assert any(isinstance(edit, AppendResource) for edit in decision.edits)
    assert any(isinstance(edit, AppendImport) for edit in decision.edits)


def test_operator_workflow_forbids_ui_only_device_create():
    decision = _plan(
        _observation(
            committed=True,
            base=None,
            desired={"mac": "02:00:00:00:00:01"},
            live=None,
            action=ActionVector.CREATE,
            resource_type="unifi_device",
            suffix="switch",
            lifecycle=LifecyclePolicy(True, "capture"),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.FORBIDDEN
    assert decision.reason is ReasonCode.FORBIDDEN_DEVICE_CREATE


def test_operator_workflow_captures_ui_only_controller_deletion():
    decision = _plan(
        _observation(
            committed=True,
            base={"mac": "02:00:00:00:00:01"},
            desired={"mac": "02:00:00:00:00:01"},
            live=None,
            action=ActionVector.CREATE,
            resource_type="unifi_device",
            suffix="switch",
            lifecycle=LifecyclePolicy(True, "capture"),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.REMOVE
    assert decision.reason is ReasonCode.CONTROLLER_RESOURCE_DELETED
    assert isinstance(decision.edits[0], DeleteResource)


def test_controller_deletion_removes_its_exact_native_import_without_self_blocking(tmp_path):
    source = (
        b'resource "unifi_device" "switch" { mac = "02:00:00:00:00:01" }\n'
        b'import { to = unifi_device.switch id = "02:00:00:00:00:01" }\n'
    )
    (tmp_path / "main.tf").write_bytes(source)
    observation = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="switch",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    snapshot = ReconcileSnapshot(
        (observation,), index_effective_module(workdir=tmp_path), (), "digest"
    )

    decision = build_reconcile_plan(snapshot).decisions[0]

    assert decision.disposition is Disposition.REMOVE
    assert [type(edit) for edit in decision.edits] == [DeleteResource, DeleteImport]
    delete_import = decision.edits[1]
    assert isinstance(delete_import, DeleteImport)
    assert delete_import.source_path == PurePosixPath("main.tf")
    assert delete_import.expected_literal == (
        b'import { to = unifi_device.switch id = "02:00:00:00:00:01" }'
    )


def test_controller_deletion_with_json_import_blocks_as_read_only(tmp_path):
    (tmp_path / "main.tf").write_bytes(
        b'resource "unifi_device" "switch" { mac = "02:00:00:00:00:01" }\n'
    )
    (tmp_path / "imports.tf.json").write_bytes(
        b'{"import":[{"to":"unifi_device.switch","id":"02:00:00:00:00:01"}]}'
    )
    observation = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="switch",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    snapshot = ReconcileSnapshot(
        (observation,), index_effective_module(workdir=tmp_path), (), "digest"
    )

    decision = build_reconcile_plan(snapshot).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.JSON_SOURCE_READ_ONLY
    assert decision.edits == ()


def test_controller_deletion_with_ambiguous_native_imports_blocks(tmp_path):
    (tmp_path / "main.tf").write_bytes(
        b'resource "unifi_device" "switch" { mac = "02:00:00:00:00:01" }\n'
        b'import { to = unifi_device.switch id = "first" }\n'
        b'import { to = unifi_device.switch id = "second" }\n'
    )
    observation = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="switch",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    snapshot = ReconcileSnapshot(
        (observation,), index_effective_module(workdir=tmp_path), (), "digest"
    )

    decision = build_reconcile_plan(snapshot).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.SOURCE_OWNERSHIP_AMBIGUOUS
    assert decision.edits == ()


def test_controller_deletion_still_blocks_on_resource_attribute_reference(tmp_path):
    (tmp_path / "main.tf").write_bytes(
        b'resource "unifi_device" "switch" { mac = "02:00:00:00:00:01" }\n'
        b'import { to = unifi_device.switch id = "02:00:00:00:00:01" }\n'
        b'output "switch_mac" { value = unifi_device.switch.mac }\n'
    )
    observation = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="switch",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    snapshot = ReconcileSnapshot(
        (observation,), index_effective_module(workdir=tmp_path), (), "digest"
    )

    decision = build_reconcile_plan(snapshot).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.DANGLING_REFERENCE
    assert decision.edits == ()


def test_resource_deletion_with_committed_reference_blocks_as_dangling():
    observation = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="switch",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    module = ModuleIndex(
        (),
        (),
        (),
        (),
        (IndexedReference(PurePosixPath("consumer.tf"), observation.address.absolute, None),),
    )
    snapshot = ReconcileSnapshot((observation,), module, (), "digest")

    decision = build_reconcile_plan(snapshot).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.DANGLING_REFERENCE


@pytest.mark.parametrize("action", [ActionVector.DELETE_CREATE, ActionVector.CREATE_DELETE])
def test_replacement_requires_attention(action):
    decision = _plan(
        _observation(base={"vlan": 1}, desired={"vlan": 2}, live={"vlan": 1}, action=action)
    ).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.REPLACEMENT_REQUIRES_ATTENTION


def test_delete_versus_live_modify_is_conflict():
    decision = _plan(
        _observation(
            committed=False,
            base={"vlan": 1},
            desired=None,
            live={"vlan": 2},
            action=ActionVector.DELETE,
        )
    ).decisions[0]

    assert decision.disposition is Disposition.CONFLICT
    assert decision.reason is ReasonCode.DELETE_MODIFY_CONFLICT


def test_json_owned_source_blocks_an_edit():
    decision = _plan(
        _observation(
            base={"vlan": 1},
            desired={"vlan": 1},
            live={"vlan": 2},
            path="main.tf.json",
        )
    ).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.JSON_SOURCE_READ_ONLY


def test_local_blocker_blocks_plan_without_masking_independent_deletion():
    deleted = _observation(
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        suffix="deleted",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    incomparable = _observation(
        base=None,
        desired=None,
        live=None,
        committed=False,
        action=None,
        resource_type="unifi_device",
        suffix="other",
        blockers=(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,),
    )

    plan = build_reconcile_plan(
        ReconcileSnapshot(
            (deleted, incomparable),
            ModuleIndex((), (), (), (), ()),
            (),
            "digest",
        )
    )

    reasons = {item.address.name: item.reason for item in plan.decisions}
    assert plan.blocked is True
    assert plan.edits == ()
    assert reasons == {
        "deleted": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "other": ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
    }


@pytest.mark.parametrize(
    "absolute",
    [
        "module.edge.unifi_network.lan",
        "unifi_network.lan[0]",
        'unifi_network.lan["blue"]',
    ],
)
def test_legal_but_unsupported_addresses_block_instead_of_disappearing(absolute):
    original = _observation(base={"vlan": 1}, desired={"vlan": 1}, live={"vlan": 2})
    address = parse_opentofu_address(absolute)
    observation = ResourceObservation(
        address,
        original.committed,
        original.base,
        original.desired,
        original.live,
        ResourceChange(address, ActionVector.UPDATE, original.live, original.desired, _object({})),
        original.lifecycle,
        original.collection_identities,
    )

    decision = _plan(observation).decisions[0]

    assert decision.address.absolute == absolute
    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.UNSUPPORTED_ADDRESS


def test_data_source_is_not_a_managed_change():
    original = _observation(base={"vlan": 1}, desired={"vlan": 1}, live={"vlan": 2})
    address = parse_opentofu_address("data.unifi_network.lan")
    observation = ResourceObservation(
        address,
        original.committed,
        original.base,
        original.desired,
        original.live,
        ResourceChange(address, ActionVector.READ, original.live, original.desired, _object({})),
        original.lifecycle,
        original.collection_identities,
    )

    plan = _plan(observation)

    assert plan.blocked is False
    assert plan.decisions == ()


def test_expanded_instance_deletion_never_emits_whole_resource_delete():
    original = _observation(
        committed=True,
        base={"mac": "02:00:00:00:00:01"},
        desired={"mac": "02:00:00:00:00:01"},
        live=None,
        action=ActionVector.CREATE,
        resource_type="unifi_device",
        lifecycle=LifecyclePolicy(True, "capture"),
    )
    address = parse_opentofu_address('unifi_device.switch["one"]')
    observation = ResourceObservation(
        address,
        original.committed,
        original.base,
        original.desired,
        original.live,
        ResourceChange(address, ActionVector.CREATE, None, original.desired, _object({})),
        original.lifecycle,
        original.collection_identities,
    )

    plan = _plan(observation)

    assert plan.blocked is True
    assert plan.edits == ()
    assert plan.decisions[0].reason is ReasonCode.UNSUPPORTED_ADDRESS


def test_declared_keyed_collection_merges_independent_member_changes():
    decision = _plan(
        _observation(
            base={"items": [{"id": "a", "value": 1}, {"id": "b", "value": 1}]},
            desired={"items": [{"id": "a", "value": 2}, {"id": "b", "value": 1}]},
            live={"items": [{"id": "a", "value": 1}, {"id": "b", "value": 3}]},
            identities=(CollectionIdentityPolicy(("items",), "id"),),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.CAPTURE_LIVE
    assert decision.reason is ReasonCode.LIVE_ONLY_CHANGE
    paths = [
        edit.anchor.attribute_path
        for edit in decision.edits
        if isinstance(edit, UpdateScalar)
    ]
    assert paths == [("items", "b", "value")]


def test_declared_keyed_map_merges_independent_member_changes():
    decision = _plan(
        _observation(
            base={"items": {"one": {"id": "a", "value": 1},
                            "two": {"id": "b", "value": 1}}},
            desired={"items": {"one": {"id": "a", "value": 2},
                               "two": {"id": "b", "value": 1}}},
            live={"items": {"one": {"id": "a", "value": 1},
                            "two": {"id": "b", "value": 3}}},
            identities=(CollectionIdentityPolicy(("items",), "id"),),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.CAPTURE_LIVE
    assert decision.reason is ReasonCode.LIVE_ONLY_CHANGE


def test_unlisted_map_is_atomic_and_blocks_divergent_concurrent_change():
    decision = _plan(
        _observation(
            base={"settings": {"first": 1, "second": 1}},
            desired={"settings": {"first": 2, "second": 1}},
            live={"settings": {"first": 1, "second": 3}},
        )
    ).decisions[0]

    assert decision.disposition is Disposition.CONFLICT
    assert decision.reason is ReasonCode.CONCURRENT_VALUE_CONFLICT


@pytest.mark.parametrize(
    "values",
    [
        [{"id": "a", "value": 2}, {"id": "a", "value": 3}],
        [{"value": 2}],
    ],
)
def test_duplicate_or_missing_collection_identity_blocks(values):
    decision = _plan(
        _observation(
            base={"items": [{"id": "a", "value": 1}]},
            desired={"items": values},
            live={"items": [{"id": "a", "value": 4}]},
            identities=(CollectionIdentityPolicy(("items",), "id"),),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.UNSTABLE_COLLECTION_IDENTITY


def test_unlisted_positional_collection_blocks_divergent_concurrent_change():
    decision = _plan(
        _observation(base={"items": [1]}, desired={"items": [2]}, live={"items": [3]})
    ).decisions[0]

    assert decision.disposition is Disposition.CONFLICT
    assert decision.reason is ReasonCode.CONCURRENT_VALUE_CONFLICT


def test_projection_blocker_becomes_blocking_decision_and_suppresses_local_edit():
    observation = _observation(
        base={"vlan": 1},
        desired={"vlan": 1},
        live={"vlan": 2},
        blockers=(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,),
    )

    plan = _plan(observation)

    assert plan.blocked is True
    assert plan.edits == ()
    assert plan.decisions[0].reason is ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION


def test_duplicate_observation_is_invalid_internal_snapshot():
    observation = _observation(base={"vlan": 1}, desired={"vlan": 1}, live={"vlan": 1})
    snapshot = ReconcileSnapshot(
        (observation, observation), ModuleIndex((), (), (), (), ()), (), "digest"
    )

    with pytest.raises(InvalidSnapshot):
        build_reconcile_plan(snapshot)


def test_current_and_deposed_observations_share_display_address_without_collapsing():
    current = _observation(
        base={"vlan": 1}, desired={"vlan": 1}, live={"vlan": 2}
    )
    deposed_address = parse_opentofu_address(
        current.address.absolute, deposed="deadbeef"
    )
    deposed = ResourceObservation(
        deposed_address,
        None,
        _object({"vlan": 0}),
        _object({"vlan": 0}),
        _object({"vlan": 0}),
        ResourceChange(
            deposed_address,
            ActionVector.NOOP,
            _object({"vlan": 0}),
            _object({"vlan": 0}),
            _object({}),
        ),
        current.lifecycle,
        (),
    )
    snapshot = ReconcileSnapshot(
        (current, deposed), ModuleIndex((), (), (), (), ()), (), "digest"
    )

    plan = build_reconcile_plan(snapshot)

    assert [(decision.address.deposed, decision.reason) for decision in plan.decisions] == [
        (None, ReasonCode.LIVE_ONLY_CHANGE),
        ("deadbeef", ReasonCode.UNSUPPORTED_ADDRESS),
    ]
    assert plan.blocked is True
    assert plan.edits == ()


def test_controller_only_fresh_observation_is_planned_as_live_resource_new():
    address = parse_opentofu_address("unifi_network.guest_wifi")
    fresh = _object({"name": "guest"})
    observation = ResourceObservation(
        address,
        None,
        None,
        None,
        None,
        None,
        LifecyclePolicy(False, "attention"),
        (),
        (),
        True,
        fresh,
        "new-id",
    )

    plan = _plan(observation)

    assert plan.blocked is False
    assert plan.decisions[0].disposition is Disposition.APPEND
    assert plan.decisions[0].reason is ReasonCode.LIVE_RESOURCE_NEW
    assert plan.edits == (
        AppendImport(address, "new-id"),
        AppendResource(address, fresh),
    )


def test_controller_only_ui_created_device_is_captured_not_forbidden_as_tofu_create():
    address = parse_opentofu_address("unifi_device.new_switch")
    fresh = _object({"mac": "02:00:00:00:00:01", "name": "new switch"})
    observation = ResourceObservation(
        address,
        None,
        None,
        None,
        None,
        None,
        LifecyclePolicy(True, "capture"),
        (),
        (),
        True,
        fresh,
        "02:00:00:00:00:01",
    )

    plan = _plan(observation)

    assert plan.blocked is False
    assert plan.decisions[0].disposition is Disposition.APPEND
    assert plan.decisions[0].reason is ReasonCode.LIVE_RESOURCE_NEW
    assert plan.edits == (
        AppendImport(address, "02:00:00:00:00:01"),
        AppendResource(address, fresh),
    )


def test_actual_planned_ui_only_create_remains_forbidden():
    decision = _plan(
        _observation(
            committed=True,
            base=None,
            desired={"mac": "02:00:00:00:00:01"},
            live=None,
            action=ActionVector.CREATE,
            resource_type="unifi_device",
            lifecycle=LifecyclePolicy(True, "capture"),
        )
    ).decisions[0]

    assert decision.disposition is Disposition.FORBIDDEN
    assert decision.reason is ReasonCode.FORBIDDEN_DEVICE_CREATE


def _owned_observation(*, base, desired, live, source_attributes):
    observation = _observation(base=base, desired=desired, live=live)
    assert observation.committed is not None
    return ResourceObservation(
        observation.address,
        _source(
            observation.address,
            desired,
            source_attributes=source_attributes,
        ),
        observation.base,
        observation.desired,
        observation.live,
        observation.change,
        observation.lifecycle,
        observation.collection_identities,
    )


def test_literal_replace_anchors_the_exact_native_hcl_expression_bytes():
    observation = _owned_observation(
        base={"name": "lan"},
        desired={"name": "lan"},
        live={"name": "guest"},
        source_attributes=(
            SourceAttribute(("name",), b'name = "la\\u006e"', b'"la\\u006e"', True),
        ),
    )

    decision = _plan(observation).decisions[0]

    assert decision.edits == (
        UpdateScalar(
            observation.address,
            decision.edits[0].anchor,
            b'"guest"',
        ),
    )
    assert decision.edits[0].anchor.expected_literal == b'"la\\u006e"'


def test_attribute_add_uses_block_anchor_and_never_serializes_absence_as_null():
    observation = _owned_observation(
        base={}, desired={}, live={"vlan": 20}, source_attributes=()
    )

    decision = _plan(observation).decisions[0]

    assert decision.edits == (
        AddAttribute(
            observation.address,
            ("vlan",),
            SourceAnchor(observation.address, None, observation.committed.block_bytes),
            b"20",
        ),
    )


def test_attribute_remove_is_distinct_from_setting_literal_null():
    owned = (
        SourceAttribute(("vlan",), b"vlan = 10", b"10", True),
    )
    remove = _plan(
        _owned_observation(
            base={"vlan": 10}, desired={"vlan": 10}, live={}, source_attributes=owned
        )
    ).decisions[0]
    set_null = _plan(
        _owned_observation(
            base={"vlan": 10},
            desired={"vlan": 10},
            live={"vlan": None},
            source_attributes=owned,
        )
    ).decisions[0]

    assert isinstance(remove.edits[0], RemoveAttribute)
    assert remove.edits[0].anchor.expected_literal == b"10"
    assert isinstance(set_null.edits[0], UpdateScalar)
    assert set_null.edits[0].replacement == b"null"


@pytest.mark.parametrize(
    "source_attributes",
    [
        (SourceAttribute(("vlan",), b"vlan = var.vlan", b"var.vlan", False),),
        (),
        (
            SourceAttribute(("vlan",), b"vlan = 10", b"10", True),
            SourceAttribute(("vlan",), b"vlan = 11", b"11", True),
        ),
    ],
    ids=["variable-expression", "absent-owner", "ambiguous-owner"],
)
def test_nonliteral_missing_or_ambiguous_attribute_ownership_blocks(source_attributes):
    observation = _owned_observation(
        base={"vlan": 10},
        desired={"vlan": 10},
        live={"vlan": 20},
        source_attributes=source_attributes,
    )

    plan = _plan(observation)

    assert plan.blocked is True
    assert plan.edits == ()
    assert plan.decisions[0].disposition is Disposition.ATTENTION
    assert plan.decisions[0].reason is ReasonCode.SOURCE_OWNERSHIP_AMBIGUOUS


_OBJECT_ID = "6a9d37ad3346f05e9f31f324"
_UUID = "be351093-c3ce-4de3-a7f5-b03486a68206"
_OTHER_UUID = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"


def _vanished(
    suffix,
    key,
    *,
    resource_type="unifi_firewall_zone",
    old_id=_OBJECT_ID,
    lifecycle=None,
):
    """A state address whose controller id the controller no longer holds."""
    observation = _observation(
        base={"id": old_id, "name": suffix},
        desired={"name": suffix},
        live=None,
        action=ActionVector.CREATE,
        resource_type=resource_type,
        suffix=suffix,
        lifecycle=lifecycle,
    )
    return replace(observation, fresh_present=False, import_id=old_id, natural_key=key)


def _unmanaged(suffix, key, *, resource_type="unifi_firewall_zone", new_id=_UUID):
    """A controller record no plan address manages."""
    return ResourceObservation(
        parse_opentofu_address(f"{resource_type}.{suffix}"),
        None,
        None,
        None,
        None,
        None,
        LifecyclePolicy(False, "attention"),
        (),
        fresh_present=True,
        fresh=_object({"name": suffix}),
        import_id=new_id,
        natural_key=key,
    )


def _plan_all(*observations):
    return build_reconcile_plan(
        ReconcileSnapshot(observations, ModuleIndex((), (), (), (), ()), (), "digest")
    )


def _reasons(plan):
    return {decision.address.absolute: decision.reason for decision in plan.decisions}


_REKEY_REASONS = {ReasonCode.CONTROLLER_ID_CHANGED, ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS}


@pytest.mark.parametrize("deletion_policy", ["attention", "capture", "forbid"])
def test_unique_natural_key_match_blocks_both_halves_of_a_controller_re_key(
    deletion_policy,
):
    plan = _plan_all(
        _vanished("iot", ("iot",), lifecycle=LifecyclePolicy(False, deletion_policy)),
        _unmanaged("iot_2", ("iot",)),
    )

    assert plan.blocked is True
    assert plan.edits == ()
    assert [
        (item.address.absolute, item.disposition, item.reason, item.edits)
        for item in plan.decisions
    ] == [
        ("unifi_firewall_zone.iot", Disposition.ATTENTION,
         ReasonCode.CONTROLLER_ID_CHANGED, ()),
        ("unifi_firewall_zone.iot_2", Disposition.ATTENTION,
         ReasonCode.CONTROLLER_ID_CHANGED, ()),
    ]


def test_re_key_keeps_the_vanished_source_path_for_the_operator():
    plan = _plan_all(_vanished("iot", ("iot",)), _unmanaged("iot_2", ("iot",)))

    decisions = {item.address.name: item for item in plan.decisions}
    assert decisions["iot"].source_path == PurePosixPath("main.tf")
    assert decisions["iot_2"].source_path is None


@pytest.mark.parametrize(
    ("vanished_count", "unmanaged_count"),
    [(2, 1), (1, 2), (2, 2)],
)
def test_non_unique_natural_key_match_blocks_every_candidate_as_ambiguous(
    vanished_count, unmanaged_count
):
    vanished = [
        _vanished(f"iot_old_{index}", ("iot",), old_id=f"{index:024x}")
        for index in range(vanished_count)
    ]
    unmanaged = [
        _unmanaged(f"iot_new_{index}", ("iot",), new_id=new_id)
        for index, new_id in enumerate((_UUID, _OTHER_UUID)[:unmanaged_count])
    ]

    plan = _plan_all(*vanished, *unmanaged)

    assert plan.blocked is True
    assert plan.edits == ()
    assert len(plan.decisions) == vanished_count + unmanaged_count
    assert {item.disposition for item in plan.decisions} == {Disposition.ATTENTION}
    assert set(_reasons(plan).values()) == {ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS}


def test_ambiguity_on_one_name_does_not_spread_to_a_unique_match_on_another():
    plan = _plan_all(
        _vanished("iot", ("iot",)),
        _vanished("iot_copy", ("iot",), old_id="7b8e48be4457f16f0a42f435"),
        _unmanaged("iot_2", ("iot",)),
        _vanished("guest", ("guest",), old_id="8c9f59cf5568a27a1b53a546"),
        _unmanaged("guest_2", ("guest",), new_id=_OTHER_UUID),
    )

    assert _reasons(plan) == {
        "unifi_firewall_zone.guest": ReasonCode.CONTROLLER_ID_CHANGED,
        "unifi_firewall_zone.guest_2": ReasonCode.CONTROLLER_ID_CHANGED,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
        "unifi_firewall_zone.iot_2": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
        "unifi_firewall_zone.iot_copy": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
    }


def test_same_natural_key_in_different_resource_types_never_pairs():
    plan = _plan_all(
        _vanished("iot", ("iot",), resource_type="unifi_firewall_zone"),
        _unmanaged("iot", ("iot",), resource_type="unifi_ap_group"),
    )

    assert _reasons(plan) == {
        "unifi_ap_group.iot": ReasonCode.LIVE_RESOURCE_NEW,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
    }


def test_unrelated_deletion_and_new_resource_keep_their_edits():
    plan = _plan_all(
        _vanished("iot", ("iot",), lifecycle=LifecyclePolicy(False, "capture")),
        _unmanaged("guest", ("guest",)),
    )

    assert plan.blocked is False
    assert _reasons(plan) == {
        "unifi_firewall_zone.guest": ReasonCode.LIVE_RESOURCE_NEW,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
    }
    assert [type(edit) for edit in plan.edits] == [
        AppendImport,
        AppendResource,
        DeleteResource,
    ]


def test_composite_natural_key_pairs_only_on_every_member():
    record_type = "unifi_dns_record"
    plan = _plan_all(
        _vanished("nas", ("nas.example.internal", "A"), resource_type=record_type),
        _unmanaged("nas_2", ("nas.example.internal", "AAAA"), resource_type=record_type),
        _vanished(
            "printer",
            ("printer.example.internal", "A"),
            resource_type=record_type,
            old_id="9da06ad06679b38b2c64b657",
        ),
        _unmanaged(
            "printer_2",
            ("printer.example.internal", "A"),
            resource_type=record_type,
            new_id=_OTHER_UUID,
        ),
    )

    assert _reasons(plan) == {
        "unifi_dns_record.nas": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_dns_record.nas_2": ReasonCode.LIVE_RESOURCE_NEW,
        "unifi_dns_record.printer": ReasonCode.CONTROLLER_ID_CHANGED,
        "unifi_dns_record.printer_2": ReasonCode.CONTROLLER_ID_CHANGED,
    }


@pytest.mark.parametrize("missing", [None, ""], ids=["absent", "empty"])
def test_unkeyed_vanished_resource_cannot_rule_out_a_re_key(missing):
    plan = _plan_all(_vanished("iot", (missing,)), _unmanaged("iot_2", ("iot",)))

    assert plan.blocked is True
    assert plan.edits == ()
    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
        "unifi_firewall_zone.iot_2": ReasonCode.LIVE_RESOURCE_NEW,
    }


@pytest.mark.parametrize("missing", [None, ""], ids=["absent", "empty"])
def test_unkeyed_unmanaged_record_cannot_rule_out_a_re_key(missing):
    plan = _plan_all(
        _vanished("iot", ("iot", "A")), _unmanaged("iot_2", ("iot", missing))
    )

    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_firewall_zone.iot_2": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
    }


def test_unkeyed_resource_does_not_hide_a_later_unique_match():
    plan = _plan_all(
        _vanished("aaa", (None,), old_id="7b8e48be4457f16f0a42f435"),
        _vanished("iot", ("iot",)),
        _unmanaged("iot_2", ("iot",)),
    )

    assert _reasons(plan) == {
        "unifi_firewall_zone.aaa": ReasonCode.CONTROLLER_ID_CHANGE_AMBIGUOUS,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_ID_CHANGED,
        "unifi_firewall_zone.iot_2": ReasonCode.CONTROLLER_ID_CHANGED,
    }


def test_type_without_a_natural_key_does_not_hide_a_later_unique_match():
    plan = _plan_all(
        _vanished("laptop", None, resource_type="unifi_client"),
        _vanished("iot", ("iot",)),
        _unmanaged("iot_2", ("iot",)),
    )

    assert _reasons(plan) == {
        "unifi_client.laptop": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_ID_CHANGED,
        "unifi_firewall_zone.iot_2": ReasonCode.CONTROLLER_ID_CHANGED,
    }


def test_unkeyed_resource_without_an_opposite_half_keeps_its_reason():
    plan = _plan_all(
        _vanished("iot", (None,)),
        _unmanaged("guest", (None,), resource_type="unifi_ap_group"),
    )

    assert _reasons(plan) == {
        "unifi_ap_group.guest": ReasonCode.LIVE_RESOURCE_NEW,
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
    }


@pytest.mark.parametrize(
    ("vanished_key", "unmanaged_key"),
    [(None, None), (("iot",), None), (None, ("iot",))],
)
def test_half_without_a_declared_natural_key_never_pairs(vanished_key, unmanaged_key):
    plan = _plan_all(
        _vanished("iot", vanished_key, resource_type="unifi_client"),
        _unmanaged("iot_2", unmanaged_key, resource_type="unifi_client"),
    )

    assert _reasons(plan) == {
        "unifi_client.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_client.iot_2": ReasonCode.LIVE_RESOURCE_NEW,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"fresh_present": None},
        {"fresh_present": True},
        {"live": _object({"name": "iot"})},
        {"base": None},
    ],
    ids=["unprojected", "still-on-controller", "provider-still-reads-it", "pending-create"],
)
def test_only_an_address_the_controller_dropped_can_be_the_vanished_half(change):
    plan = _plan_all(
        replace(_vanished("iot", ("iot",)), **change), _unmanaged("iot_2", ("iot",))
    )

    reasons = _reasons(plan)
    assert reasons["unifi_firewall_zone.iot_2"] is ReasonCode.LIVE_RESOURCE_NEW
    assert reasons["unifi_firewall_zone.iot"] not in _REKEY_REASONS


def test_a_planned_destroy_is_not_the_vanished_half():
    vanished = _vanished("iot", ("iot",))
    assert vanished.change is not None
    destroy = replace(
        vanished,
        committed=None,
        desired=None,
        live=vanished.base,
        change=replace(vanished.change, action=ActionVector.DELETE),
    )

    plan = _plan_all(destroy, _unmanaged("iot_2", ("iot",)))

    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.PENDING_DELETE,
        "unifi_firewall_zone.iot_2": ReasonCode.LIVE_RESOURCE_NEW,
    }


def test_a_change_other_than_create_is_not_the_vanished_half():
    vanished = _vanished("iot", ("iot",))
    assert vanished.change is not None
    updated = replace(
        vanished,
        live=vanished.base,
        change=replace(vanished.change, action=ActionVector.UPDATE),
    )

    plan = _plan_all(updated, _unmanaged("iot_2", ("iot",)))

    reasons = _reasons(plan)
    assert reasons["unifi_firewall_zone.iot_2"] is ReasonCode.LIVE_RESOURCE_NEW
    assert reasons["unifi_firewall_zone.iot"] not in _REKEY_REASONS


@pytest.mark.parametrize(
    "change",
    [
        {"committed": _source(parse_opentofu_address("unifi_firewall_zone.iot_2"), {})},
        {
            "desired": _object({"id": _UUID, "name": "iot"}),
            "live": _object({"id": _UUID, "name": "iot"}),
            "change": ResourceChange(
                parse_opentofu_address("unifi_firewall_zone.iot_2"),
                ActionVector.NOOP,
                _object({"id": _UUID, "name": "iot"}),
                _object({"id": _UUID, "name": "iot"}),
                _object({}),
            ),
        },
    ],
    ids=["declared-in-source", "planned-import"],
)
def test_only_an_unmanaged_controller_record_can_be_the_new_half(change):
    unmanaged = replace(_unmanaged("iot_2", ("iot",)), **change)

    plan = _plan_all(_vanished("iot", ("iot",)), unmanaged)

    reasons = _reasons(plan)
    assert reasons["unifi_firewall_zone.iot"] is ReasonCode.CONTROLLER_RESOURCE_DELETED
    assert reasons["unifi_firewall_zone.iot_2"] not in _REKEY_REASONS


@pytest.mark.parametrize(
    "change",
    [
        {"fresh_present": False},
        {"desired": _object({"name": "iot"})},
        {"live": _object({"name": "iot"})},
    ],
    ids=["absent-from-controller", "desired-only", "live-only"],
)
def test_contradictory_new_half_stays_an_invalid_snapshot_not_a_re_key(change):
    unmanaged = replace(_unmanaged("iot_2", ("iot",)), **change)

    with pytest.raises(InvalidSnapshot):
        _plan_all(_vanished("iot", ("iot",)), unmanaged)


@pytest.mark.parametrize(
    "change",
    [{"desired": None}, {"change": None}],
    ids=["no-desired-value", "no-planned-change"],
)
def test_contradictory_vanished_half_stays_an_invalid_snapshot_not_a_re_key(change):
    vanished = replace(_vanished("iot", ("iot",)), **change)

    with pytest.raises(InvalidSnapshot):
        _plan_all(vanished, _unmanaged("iot_2", ("iot",)))


def test_state_orphan_is_not_the_new_half():
    orphan = replace(_unmanaged("iot_2", ("iot",)), base=_object({"name": "iot"}))

    plan = _plan_all(_vanished("iot", ("iot",)), orphan)

    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_firewall_zone.iot_2": ReasonCode.STATE_ORPHANED,
    }


def test_unmanaged_record_without_projected_values_is_not_the_new_half():
    unmanaged = replace(
        _unmanaged("iot_2", ("iot",)),
        fresh=None,
        blocking_reasons=(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,),
    )

    plan = _plan_all(_vanished("iot", ("iot",)), unmanaged)

    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED,
        "unifi_firewall_zone.iot_2": ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
    }


def test_re_key_outranks_the_local_blockers_of_either_half():
    vanished = replace(
        _vanished("iot", ("iot",)),
        blocking_reasons=(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,),
    )
    unmanaged = replace(
        _unmanaged("iot_2", ("iot",)),
        blocking_reasons=(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,),
    )

    plan = _plan_all(vanished, unmanaged)

    assert set(_reasons(plan).values()) == {ReasonCode.CONTROLLER_ID_CHANGED}


def test_data_sources_never_take_part_in_re_key_pairing():
    data = replace(
        _unmanaged("iot_2", ("iot",)),
        address=parse_opentofu_address("data.unifi_firewall_zone.iot_2"),
    )

    plan = _plan_all(_vanished("iot", ("iot",)), data)

    assert _reasons(plan) == {
        "unifi_firewall_zone.iot": ReasonCode.CONTROLLER_RESOURCE_DELETED
    }


def _upgrade_damaged_policy(*, base_id, live_id):
    # The upgrade cleared network_ids and disabled the policy; as a value
    # diff alone this is a capturable live-only change.
    observation = _observation(
        base={"enabled": True, "network_ids": ["6a9d37ad3346f05e9f31f325"]},
        desired={"enabled": True, "network_ids": ["6a9d37ad3346f05e9f31f325"]},
        live={"enabled": False, "network_ids": []},
        resource_type="unifi_firewall_policy",
        suffix="allow_iot_dns",
    )
    return replace(observation, base_id=base_id, live_id=live_id)


def test_refreshed_id_change_blocks_value_capture_for_the_same_address():
    plan = _plan(_upgrade_damaged_policy(base_id=_OBJECT_ID, live_id=_UUID))

    decision = plan.decisions[0]
    assert plan.blocked is True
    assert plan.edits == ()
    assert decision.disposition is Disposition.ATTENTION
    assert decision.reason is ReasonCode.CONTROLLER_ID_CHANGED
    assert decision.edits == ()
    assert decision.source_path == PurePosixPath("main.tf")


def test_refreshed_id_change_outranks_local_blockers():
    observation = replace(
        _upgrade_damaged_policy(base_id=_OBJECT_ID, live_id=_UUID),
        blocking_reasons=(ReasonCode.STALE_CONTROLLER_OBSERVATION,),
    )

    assert _plan(observation).decisions[0].reason is ReasonCode.CONTROLLER_ID_CHANGED


@pytest.mark.parametrize(
    ("base_id", "live_id"),
    [(_OBJECT_ID, _OBJECT_ID), (_UUID, _UUID), (None, _UUID), (_OBJECT_ID, None), (None, None)],
)
def test_stable_or_unobserved_id_leaves_value_capture_alone(base_id, live_id):
    decision = _plan(_upgrade_damaged_policy(base_id=base_id, live_id=live_id)).decisions[0]

    assert decision.disposition is Disposition.CAPTURE_LIVE
    assert decision.reason is ReasonCode.LIVE_ONLY_CHANGE
