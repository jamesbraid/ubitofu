# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import json
import shutil
import subprocess
from pathlib import PurePosixPath

import pytest

from ubitofu.errors import ExternalDocumentError
from ubitofu.module_index import IndexedResource, IndexedSource, ModuleIndex
from ubitofu.reconcile_model import (
    ActionVector,
    ControllerProjection,
    Disposition,
    ProviderSchema,
    ReasonCode,
    parse_opentofu_address,
)
from ubitofu.reconcile_planner import build_reconcile_plan
from ubitofu.reconcile_snapshot import normalize_reconcile_snapshot
from ubitofu.tofu_json import (
    parse_plan_document,
    parse_provider_schema,
    parse_pulled_state,
    parse_state_document,
    validate_document_header,
)
from ubitofu.values import FrozenObject, freeze_value


def _resource_change(
    *, actions, before, after, before_sensitive=None, after_sensitive=None
):
    return {
        "address": "unifi_network.lan",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "change": {
            "actions": actions,
            "before": before,
            "after": after,
            "after_unknown": {},
            "before_sensitive": {} if before_sensitive is None else before_sensitive,
            "after_sensitive": {} if after_sensitive is None else after_sensitive,
        },
    }


def _state_document_with_resource(row):
    return {
        "format_version": "1.0",
        "values": {"root_module": {"resources": [row]}},
    }


@pytest.mark.parametrize("kind", ["plan", "state"])
def test_external_documents_reject_malformed_absolute_resource_addresses(kind):
    row = {
        "address": "not an address",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "values": {"name": "lan"},
    }
    if kind == "plan":
        row["change"] = {
            "actions": ["create"],
            "before": None,
            "after": {"name": "lan"},
            "after_unknown": {},
        }
        document = {
            "format_version": "1.0",
            "errored": False,
            "resource_changes": [row],
        }
        parse = parse_plan_document
    else:
        document = _state_document_with_resource(row)
        parse = parse_state_document

    with pytest.raises(ExternalDocumentError) as exc_info:
        parse(document)

    assert (exc_info.value.kind, exc_info.value.field, exc_info.value.reason) == (
        kind,
        "address",
        "invalid document",
    )
    assert "not an address" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("field", "mismatch"),
    [
        ("mode", "data"),
        ("type", "unifi_wlan"),
        ("name", "guest"),
        ("module_address", "module.other"),
        ("index", "green"),
    ],
)
def test_plan_rejects_metadata_that_disagrees_with_legal_absolute_address(
    field, mismatch
):
    row = {
        "address": 'module.edge.unifi_network.lan["blue"]',
        "module_address": "module.edge",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "index": "blue",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": {"name": "lan"},
            "after_unknown": {},
        },
    }
    row[field] = mismatch

    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_plan_document(
            {
                "format_version": "1.0",
                "errored": False,
                "resource_changes": [row],
            }
        )

    assert (exc_info.value.kind, exc_info.value.field, exc_info.value.reason) == (
        "plan",
        "address",
        "invalid document",
    )


@pytest.mark.parametrize(
    ("value", "kind", "expected"),
    [
        ({"format_version": "1.0", "errored": False, "future": {"kept": True}}, "plan", (1, 0)),
        ({"format_version": "1.9"}, "state", (1, 9)),
        ({"format_version": "1.2"}, "provider_schema", (1, 2)),
    ],
)
def test_validate_document_header_accepts_supported_major_and_preserves_minor_fields(
    value, kind, expected
):
    header, document = validate_document_header(value, kind=kind)

    assert header.format_version == expected
    assert document is value


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ([], "plan"),
        ({}, "plan"),
        ({"format_version": 1, "errored": False}, "plan"),
        ({"format_version": "2.0", "errored": False}, "plan"),
        ({"format_version": "1.0"}, "plan"),
        ({"format_version": "1.0", "errored": "false"}, "plan"),
        ({"format_version": "1.0", "errored": True}, "plan"),
    ],
)
def test_validate_document_header_rejects_malformed_or_errored_documents(value, kind):
    with pytest.raises(ExternalDocumentError):
        validate_document_header(value, kind=kind)


def test_parse_plan_retains_only_used_saved_plan_fields_and_deep_copies_input():
    raw = {
        "format_version": "1.99",
        "errored": False,
        "prior_state": {
            "format_version": "1.0",
            "values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "unifi_network.lan",
                            "mode": "managed",
                            "type": "unifi_network",
                            "name": "lan",
                            "values": {"name": "lan", "vlan": 11},
                            "provider_name": "ignored-minor-field",
                        }
                    ]
                }
            },
        },
        "resource_changes": [
            {
                "address": "unifi_network.lan",
                "mode": "managed",
                "type": "unifi_network",
                "name": "lan",
                "change": {
                    "actions": ["update"],
                    "before": {"name": "lan", "vlan": 11},
                    "after": {"name": "lan", "vlan": 10},
                    "after_unknown": {"computed": True},
                    "ignored": "minor extension",
                },
            }
        ],
        "resource_drift": [
            {
                "address": "unifi_network.lan",
                "mode": "managed",
                "type": "unifi_network",
                "name": "lan",
                "change": {
                    "actions": ["update"],
                    "before": {"name": "lan", "vlan": 9},
                    "after": {"name": "lan", "vlan": 11},
                    "after_unknown": {},
                },
            }
        ],
        "unknown_minor_field": {"do": "not retain"},
    }

    parsed = parse_plan_document(raw)
    raw["resource_changes"][0]["change"]["before"]["vlan"] = 999

    assert parsed.format_version == (1, 99)
    assert parsed.refreshed_state.resources[0][1] == FrozenObject(
        (("name", "lan"), ("vlan", 11))
    )
    assert parsed.previous_run_state.resources[0][1] == FrozenObject(
        (("name", "lan"), ("vlan", 9))
    )
    assert parsed.changes[0].before == FrozenObject((("name", "lan"), ("vlan", 11)))
    assert parsed.changes[0].after_unknown == FrozenObject((("computed", True),))
    assert parsed.plan_time_live[0][1] == parsed.changes[0].before
    assert len(parsed.changes) == 1


def test_parse_plan_retains_sensitive_masks_without_exposing_values_through_them():
    raw = {
        "format_version": "1.0",
        "errored": False,
        "prior_state": {"format_version": "1.0", "values": {}},
        "resource_changes": [{
            "address": "unifi_wlan.wifi",
            "mode": "managed",
            "type": "unifi_wlan",
            "name": "wifi",
            "change": {
                "actions": ["update"],
                "before": {"passphrase": "synthetic-before"},
                "after": {"passphrase": "synthetic-after"},
                "after_unknown": {},
                "before_sensitive": {"passphrase": True},
                "after_sensitive": {"passphrase": True},
            },
        }],
    }

    parsed = parse_plan_document(raw)

    assert parsed.changes[0].before_sensitive == FrozenObject((("passphrase", True),))
    assert parsed.changes[0].after_sensitive == FrozenObject((("passphrase", True),))
    assert "synthetic" not in repr(parsed.changes[0].before_sensitive)


def test_parse_plan_accepts_nonsensitive_collection_elements_in_mask():
    raw = {
        "format_version": "1.0",
        "errored": False,
        "prior_state": {"format_version": "1.0", "values": {}},
        "resource_changes": [
            _resource_change(
                actions=["no-op"],
                before={"device_macs": ["aa:bb"], "passphrase": "synthetic-secret"},
                after={"device_macs": ["aa:bb"], "passphrase": "synthetic-secret"},
                before_sensitive={"device_macs": [False], "passphrase": True},
                after_sensitive={"device_macs": [False], "passphrase": True},
            )
        ],
    }

    parsed = parse_plan_document(raw)

    assert parsed.changes[0].before_sensitive == freeze_value(
        {"device_macs": [False], "passphrase": True}
    )
    assert parsed.changes[0].after_sensitive == parsed.changes[0].before_sensitive


def test_parse_fresh_create_accepts_omitted_prior_state_and_root_false_mask():
    raw = {
        "format_version": "1.2",
        "terraform_version": "1.12.0",
        "errored": False,
        "resource_changes": [
            _resource_change(
                actions=["create"],
                before=None,
                after={"name": "lan"},
                before_sensitive=False,
            )
        ],
    }

    parsed = parse_plan_document(raw)

    assert parsed.refreshed_state.resources == ()
    assert parsed.previous_run_state.resources == ()
    assert parsed.changes[0].before_sensitive == FrozenObject(())
    assert parsed.changes[0].after_sensitive == FrozenObject(())


def test_parse_delete_accepts_root_false_after_sensitive_mask():
    raw = {
        "format_version": "1.2",
        "terraform_version": "1.12.0",
        "errored": False,
        "prior_state": {
            "format_version": "1.0",
            "values": {"root_module": {"resources": [{
                "address": "unifi_network.lan",
                "mode": "managed",
                "type": "unifi_network",
                "name": "lan",
                "values": {"name": "lan"},
                "sensitive_values": {},
            }]}},
        },
        "resource_changes": [
            _resource_change(
                actions=["delete"],
                before={"name": "lan"},
                after=None,
                after_sensitive=False,
            )
        ],
    }

    parsed = parse_plan_document(raw)

    assert parsed.changes[0].before_sensitive == FrozenObject(())
    assert parsed.changes[0].after_sensitive == FrozenObject(())


@pytest.mark.parametrize(
    ("actions", "before", "after"),
    [
        (["update"], {"name": "old"}, {"name": "new"}),
        (["delete"], {"name": "old"}, None),
        (["create"], {"name": "impossible"}, {"name": "new"}),
    ],
)
def test_plan_without_prior_state_rejects_non_fresh_create_changes(
    actions, before, after
):
    raw = {
        "format_version": "1.2",
        "errored": False,
        "resource_changes": [
            _resource_change(actions=actions, before=before, after=after)
        ],
    }

    with pytest.raises(ExternalDocumentError, match="prior_state"):
        parse_plan_document(raw)


def test_plan_of_an_empty_module_has_no_changes_and_no_state():
    # What OpenTofu 1.12 writes for a module that configures and holds nothing.
    parsed = parse_plan_document({
        "format_version": "1.2",
        "terraform_version": "1.12.0",
        "planned_values": {"root_module": {}},
        "configuration": {"root_module": {}},
        "errored": False,
    })

    assert parsed.changes == ()
    assert parsed.plan_time_live == ()
    assert parsed.refreshed_state.resources == ()
    assert parsed.previous_run_state.resources == ()


@pytest.mark.parametrize("resource_changes", ["absent", None])
def test_plan_with_refreshed_objects_requires_their_changes(resource_changes):
    raw = {
        "format_version": "1.2",
        "errored": False,
        "prior_state": _state_document_with_resource({
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "values": {"id": "synthetic-id", "name": "lan"},
        }),
    }
    if resource_changes != "absent":
        raw["resource_changes"] = resource_changes

    assert _rejection(raw) == "invalid plan document (resource_changes): missing field"


def test_plan_with_an_empty_prior_state_needs_no_changes():
    parsed = parse_plan_document({
        "format_version": "1.2",
        "errored": False,
        "prior_state": {"format_version": "1.0", "values": {"root_module": {}}},
    })

    assert parsed.changes == ()


@pytest.mark.parametrize("field", ["resource_changes", "resource_drift"])
def test_plan_rejects_a_change_list_that_is_not_a_list(field):
    raw = {"format_version": "1.2", "errored": False, field: {}}

    assert _rejection(raw) == f"invalid plan document ({field}): invalid document"


@pytest.mark.parametrize("prior_state", [None, [], False])
def test_plan_rejects_present_malformed_prior_state(prior_state):
    raw = {
        "format_version": "1.2",
        "errored": False,
        "prior_state": prior_state,
        "resource_changes": [],
    }

    with pytest.raises(ExternalDocumentError, match="prior_state"):
        parse_plan_document(raw)


def test_parsed_create_and_delete_reach_planner_as_typed_pending_decisions():
    create = parse_plan_document({
        "format_version": "1.2",
        "errored": False,
        "resource_changes": [
            _resource_change(
                actions=["create"],
                before=None,
                after={"name": "lan"},
                before_sensitive=False,
            )
        ],
    })
    delete = parse_plan_document({
        "format_version": "1.2",
        "errored": False,
        "prior_state": {
            "format_version": "1.0",
            "values": {"root_module": {"resources": [{
                "address": "unifi_network.lan",
                "mode": "managed",
                "type": "unifi_network",
                "name": "lan",
                "values": {"name": "lan"},
            }]}},
        },
        "resource_changes": [
            _resource_change(
                actions=["delete"],
                before={"name": "lan"},
                after=None,
                after_sensitive=False,
            )
        ],
    })
    source = IndexedSource(PurePosixPath("main.tf"), "native", True, None, None)
    create_module = ModuleIndex(
        (source,),
        (IndexedResource("unifi_network.lan", source.relative_path, None, True),),
        (),
        (),
        (),
    )

    create_decision = build_reconcile_plan(normalize_reconcile_snapshot(
        plan=create,
        schema=ProviderSchema(()),
        live=ControllerProjection((), (), "create-digest"),
        module=create_module,
    )).decisions[0]
    delete_decision = build_reconcile_plan(normalize_reconcile_snapshot(
        plan=delete,
        schema=ProviderSchema(()),
        live=ControllerProjection((), (), "delete-digest"),
        module=ModuleIndex((), (), (), (), ()),
    )).decisions[0]

    assert (create_decision.disposition, create_decision.reason) == (
        Disposition.PRESERVE_CODE,
        ReasonCode.PENDING_CREATE,
    )
    assert (delete_decision.disposition, delete_decision.reason) == (
        Disposition.PRESERVE_CODE,
        ReasonCode.PENDING_DELETE,
    )


@pytest.mark.skipif(shutil.which("tofu") is None, reason="OpenTofu is not installed")
def test_installed_opentofu_create_and_delete_documents_match_parser_contract(tmp_path):
    config = tmp_path / "main.tf"
    config.write_text(
        'terraform { required_version = ">= 1.12.0" }\n'
        'resource "terraform_data" "contract" { input = "create" }\n'
    )

    def run(*arguments):
        return subprocess.run(
            ("tofu", *arguments),
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    run("init", "-backend=false", "-input=false")
    run("plan", "-input=false", "-out=create.tfplan")
    create_raw = json.loads(run("show", "-json", "create.tfplan"))
    assert create_raw["terraform_version"].startswith("1.12.")
    assert create_raw["resource_changes"][0]["change"]["before_sensitive"] is False

    create = parse_plan_document(create_raw)
    assert create.refreshed_state.resources == ()
    assert create.changes[0].action is ActionVector.CREATE
    assert create.changes[0].before_sensitive == FrozenObject(())

    run("apply", "-input=false", "-auto-approve", "create.tfplan")
    config.write_text('terraform { required_version = ">= 1.12.0" }\n')
    run("plan", "-input=false", "-out=delete.tfplan")
    delete_raw = json.loads(run("show", "-json", "delete.tfplan"))
    assert delete_raw["resource_changes"][0]["change"]["after_sensitive"] is False

    delete = parse_plan_document(delete_raw)
    assert delete.changes[0].action is ActionVector.DELETE
    assert delete.changes[0].after_sensitive == FrozenObject(())


def test_parse_state_and_provider_schema_copy_nested_external_values():
    state_raw = {
        "format_version": "1.0",
        "values": {"root_module": {"resources": [{
            "address": 'unifi_network.lan["blue"]',
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "index": "blue",
            "values": {"nested": [{"enabled": True}]},
        }]}},
    }
    schema_raw = {
        "format_version": "1.0",
        "provider_schemas": {
            "synthetic/provider": {
                "resource_schemas": {
                    "unifi_network": {
                        "block": {
                            "attributes": {"name": {"required": True, "type": "string"}}
                        }
                    }
                }
            }
        },
    }

    state = parse_state_document(state_raw)
    schema = parse_provider_schema(schema_raw)
    state_raw["values"]["root_module"]["resources"][0]["values"]["nested"][0][
        "enabled"
    ] = False

    assert state.resources[0][0].index == "blue"
    assert state.resources[0][1] == FrozenObject(
        (("nested", (FrozenObject((("enabled", True),)),)),)
    )
    assert schema.resources[0][0] == "unifi_network"


def test_provider_schema_keeps_data_sources_apart_from_resources():
    """Catches a data source schema leaking into the managed resource set, or lost."""
    block = {"block": {"attributes": {"name": {"required": True, "type": "string"}}}}
    schema = parse_provider_schema({
        "format_version": "1.0",
        "provider_schemas": {
            "synthetic/provider": {
                "resource_schemas": {"unifi_network": block},
                "data_source_schemas": {"unifi_firewall_zone": block, "unifi_network": block},
            }
        },
    })

    assert [name for name, _ in schema.resources] == ["unifi_network"]
    assert [name for name, _ in schema.data_sources] == [
        "unifi_firewall_zone",
        "unifi_network",
    ]


@pytest.mark.parametrize(
    "data_sources",
    [
        [],
        {"unifi_firewall_zone": {"block": {"attributes": {"name": {"required": True}}}}},
    ],
)
def test_provider_schema_rejects_malformed_data_sources(data_sources):
    with pytest.raises(ExternalDocumentError):
        parse_provider_schema({
            "format_version": "1.0",
            "provider_schemas": {"synthetic/provider": {"data_source_schemas": data_sources}},
        })


def test_provider_schema_rejects_conflicting_data_sources_across_providers():
    def provider(kind: str) -> dict[str, object]:
        attribute = {"required": True, "type": kind}
        return {
            "data_source_schemas": {
                "unifi_firewall_zone": {"block": {"attributes": {"name": attribute}}}
            }
        }

    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_provider_schema({
            "format_version": "1.0",
            "provider_schemas": {"a/unifi": provider("string"), "b/unifi": provider("number")},
        })

    assert (exc_info.value.kind, exc_info.value.field, exc_info.value.reason) == (
        "provider_schema",
        "resource_type",
        "invalid document",
    )


_NAME_BLOCK = {"block": {"attributes": {"name": {"required": True, "type": "string"}}}}


@pytest.mark.parametrize(
    ("provider", "field"),
    [
        ({"resource_schemas": []}, "resource_schemas"),
        ({"data_source_schemas": "unifi_network"}, "data_source_schemas"),
        ({"data_source_schemas": {1: _NAME_BLOCK}}, "resource_type"),
        ({"resource_schemas": {"unifi_network": {**_NAME_BLOCK, "x": float("nan")}}},
         "resource_schema"),
    ],
)
def test_provider_schema_names_the_malformed_schema_field(provider, field):
    """Catches a schema error that points the operator at the wrong part of the document."""
    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_provider_schema({
            "format_version": "1.0",
            "provider_schemas": {"synthetic/provider": provider},
        })

    assert (exc_info.value.kind, exc_info.value.field, exc_info.value.reason) == (
        "provider_schema",
        field,
        "invalid document",
    )


def test_parse_state_retains_value_free_sensitivity_masks():
    state = parse_state_document({
        "format_version": "1.0",
        "values": {"root_module": {"resources": [{
            "address": "unifi_wlan.wifi",
            "mode": "managed",
            "type": "unifi_wlan",
            "name": "wifi",
            "values": {"name": "wifi", "passphrase": "synthetic-secret"},
            "sensitive_values": {"passphrase": True},
        }]}},
    })

    assert state.sensitive_values == ((
        parse_opentofu_address("unifi_wlan.wifi"),
        FrozenObject((("passphrase", True),)),
    ),)
    assert "synthetic-secret" not in repr(state.sensitive_values)


@pytest.mark.parametrize(
    "invalid_mask",
    ["yes", {"passphrase": "yes"}, {"nested": [None]}],
)
def test_plan_rejects_invalid_sensitive_masks(invalid_mask):
    raw = {
        "format_version": "1.0",
        "errored": False,
        "prior_state": {"format_version": "1.0", "values": {}},
        "resource_changes": [{
            "address": "unifi_wlan.wifi",
            "mode": "managed",
            "type": "unifi_wlan",
            "name": "wifi",
            "change": {
                "actions": ["no-op"],
                "before": {"passphrase": "synthetic-secret"},
                "after": {"passphrase": "synthetic-secret"},
                "after_unknown": {},
                "before_sensitive": invalid_mask,
                "after_sensitive": {"passphrase": True},
            },
        }],
    }

    with pytest.raises(ExternalDocumentError):
        parse_plan_document(raw)


def test_state_rejects_invalid_sensitive_mask():
    raw = {
        "format_version": "1.0",
        "values": {"root_module": {"resources": [{
            "address": "unifi_wlan.wifi",
            "mode": "managed",
            "type": "unifi_wlan",
            "name": "wifi",
            "values": {"name": "wifi", "passphrase": "synthetic-secret"},
            "sensitive_values": {"passphrase": "false"},
        }]}},
    }

    with pytest.raises(ExternalDocumentError):
        parse_state_document(raw)


def test_plan_and_state_keep_current_and_deposed_instances_with_same_absolute_address():
    rows = [
        {
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "values": {"name": "current"},
        },
        {
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "deposed": "deadbeef",
            "values": {"name": "deposed"},
        },
    ]
    state_raw = {
        "format_version": "1.0",
        "values": {"root_module": {"resources": rows}},
    }
    changes = [
        {
            **{key: value for key, value in row.items() if key != "values"},
            "change": {
                "actions": ["no-op"],
                "before": row["values"],
                "after": row["values"],
                "after_unknown": {},
            },
        }
        for row in rows
    ]
    plan_raw = {
        "format_version": "1.0",
        "errored": False,
        "prior_state": state_raw,
        "resource_changes": changes,
    }

    state = parse_state_document(state_raw)
    plan = parse_plan_document(plan_raw)

    decoded_state = [
        (address.deposed, dict(values.items)["name"])
        for address, values in state.resources
    ]
    assert decoded_state == [
        (None, "current"),
        ("deadbeef", "deposed"),
    ]
    assert [(change.address.deposed, change.before) for change in plan.changes] == [
        (None, FrozenObject((("name", "current"),))),
        ("deadbeef", FrozenObject((("name", "deposed"),))),
    ]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda raw: raw["resource_changes"][0]["change"].update(actions=["move"]),
        lambda raw: raw["resource_changes"][0]["change"].update(before=[]),
        lambda raw: raw["resource_changes"][0].pop("address"),
    ],
)
def test_parse_plan_rejects_malformed_used_fields(mutator):
    raw = {
        "format_version": "1.0",
        "errored": False,
        "prior_state": {"format_version": "1.0", "values": {"root_module": {}}},
        "resource_changes": [{
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "change": {"actions": ["no-op"], "before": {}, "after": {},
                       "after_unknown": {}},
        }],
    }
    mutator(raw)

    with pytest.raises(ExternalDocumentError):
        parse_plan_document(raw)


def _rejection(raw):
    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_plan_document(raw)
    return str(exc_info.value)


def _refreshed_plan(*, prior=None, changes=(), drift=None, prior_extra=None):
    raw = {
        "format_version": "1.2",
        "errored": False,
        "resource_changes": list(changes),
    }
    if prior is not None:
        raw["prior_state"] = _state_document_with_resource({
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "values": prior,
            **(prior_extra or {}),
        })
    if drift is not None:
        raw["resource_drift"] = list(drift)
    return raw


_LAN = parse_opentofu_address("unifi_network.lan")


def test_drift_update_puts_the_previous_run_back_as_the_merge_base():
    refreshed = {"name": "lan", "vlan": 20, "passphrase": "synthetic-ui"}
    plan = parse_plan_document(_refreshed_plan(
        prior=refreshed,
        prior_extra={"sensitive_values": {"passphrase": True}},
        changes=[_resource_change(
            actions=["update"], before=refreshed, after={**refreshed, "vlan": 10},
        )],
        drift=[_resource_change(
            actions=["update"],
            before={"name": "lan", "vlan": 10, "auth": "synthetic-base"},
            after=refreshed,
            before_sensitive={"auth": True},
        )],
    ))

    assert plan.previous_run_state.resources == (
        (_LAN, freeze_value({"name": "lan", "vlan": 10, "auth": "synthetic-base"})),
    )
    assert plan.previous_run_state.sensitive_values == ((_LAN, freeze_value({"auth": True})),)
    assert plan.refreshed_state.sensitive_values == (
        (_LAN, freeze_value({"passphrase": True})),
    )
    assert plan.plan_time_live == ((_LAN, freeze_value(refreshed)),)
    assert [change.action for change in plan.changes] == [ActionVector.UPDATE]


def test_drift_under_a_no_op_change_still_sets_the_merge_base():
    # A provider that rewrites a value on Read plans a no-op, so the drift
    # entry is the only record of what the previous run held.
    refreshed = {"id": "new", "name": "lan"}
    plan = parse_plan_document(_refreshed_plan(
        prior=refreshed,
        changes=[_resource_change(actions=["no-op"], before=refreshed, after=refreshed)],
        drift=[_resource_change(
            actions=["update"], before={"id": "old", "name": "lan"}, after=refreshed
        )],
    ))

    assert plan.previous_run_state.resources == (
        (_LAN, freeze_value({"id": "old", "name": "lan"})),
    )
    assert plan.plan_time_live == ((_LAN, freeze_value(refreshed)),)


def test_identities_are_read_when_present_and_follow_the_drift_back():
    refreshed = {"id": "new", "name": "lan"}
    noop = _resource_change(actions=["no-op"], before=refreshed, after=refreshed)
    noop["change"] |= {"before_identity": {"id": "new"}, "after_identity": {"id": "new"}}
    drift = _resource_change(actions=["update"], before={"id": "old"}, after=refreshed)
    drift["change"] |= {"before_identity": {"id": "old"}, "after_identity": {"id": "new"}}

    plan = parse_plan_document(_refreshed_plan(
        prior=refreshed,
        prior_extra={"identity": {"id": "new"}},
        changes=[noop],
        drift=[drift],
    ))

    assert plan.refreshed_state.identities == ((_LAN, freeze_value({"id": "new"})),)
    assert plan.previous_run_state.identities == ((_LAN, freeze_value({"id": "old"})),)
    assert plan.changes[0].before_identity == freeze_value({"id": "new"})
    assert plan.changes[0].after_identity == freeze_value({"id": "new"})


def test_missing_identities_stay_unknown_rather_than_carried_across_the_drift():
    refreshed = {"id": "new", "name": "lan"}
    plan = parse_plan_document(_refreshed_plan(
        prior=refreshed,
        prior_extra={"identity": {"id": "new"}},
        changes=[_resource_change(actions=["no-op"], before=refreshed, after=refreshed)],
        drift=[_resource_change(actions=["update"], before={"id": "old"}, after=refreshed)],
    ))

    assert plan.changes[0].before_identity is None
    assert plan.refreshed_state.identities == ((_LAN, freeze_value({"id": "new"})),)
    assert plan.previous_run_state.identities == ()


@pytest.mark.parametrize("field", ["before_identity", "after_identity"])
@pytest.mark.parametrize("identity", [[], "id", 1])
def test_malformed_change_identity_is_rejected(field, identity):
    refreshed = {"name": "lan"}
    change = _resource_change(actions=["no-op"], before=refreshed, after=refreshed)
    change["change"][field] = identity

    assert _rejection(_refreshed_plan(prior=refreshed, changes=[change])) == (
        "invalid plan document (identity): invalid document"
    )


def test_malformed_state_identity_is_rejected():
    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_state_document(_state_document_with_resource({
            "address": "unifi_network.lan",
            "mode": "managed",
            "type": "unifi_network",
            "name": "lan",
            "values": {},
            "identity": [],
        }))

    assert str(exc_info.value) == "invalid state document (identity): invalid document"


def test_state_rejects_the_same_address_twice():
    row = {
        "address": "unifi_network.lan",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "values": {},
    }

    with pytest.raises(ExternalDocumentError) as exc_info:
        parse_state_document({
            "format_version": "1.0",
            "values": {"root_module": {"resources": [row, row]}},
        })

    assert str(exc_info.value) == "invalid state document (address): invalid document"


def test_drift_only_deletion_stays_out_of_planned_changes():
    plan = parse_plan_document(_refreshed_plan(
        drift=[_resource_change(actions=["delete"], before={"name": "lan"}, after=None)],
    ))

    assert plan.changes == ()
    assert plan.refreshed_state.resources == ()
    assert plan.previous_run_state.resources == ((_LAN, freeze_value({"name": "lan"})),)
    assert plan.plan_time_live == ((_LAN, None),)


def test_pending_import_read_is_live_before_state_holds_it():
    read = {"id": "imported", "name": "lan"}
    raw = _refreshed_plan(
        changes=[_resource_change(actions=["no-op"], before=read, after=read)],
    )
    raw["prior_state"] = {"format_version": "1.0", "values": {}}

    plan = parse_plan_document(raw)

    assert plan.previous_run_state.resources == ()
    assert plan.plan_time_live == ((_LAN, freeze_value(read)),)


@pytest.mark.parametrize(
    ("prior", "drift"),
    [
        ({"vlan": 20}, _resource_change(
            actions=["update"], before={"vlan": 10}, after={"vlan": 30})),
        (None, _resource_change(
            actions=["update"], before={"vlan": 10}, after={"vlan": 20})),
        ({"vlan": 20}, _resource_change(
            actions=["delete"], before={"vlan": 20}, after=None)),
        (None, _resource_change(actions=["delete"], before=None, after=None)),
        (None, _resource_change(actions=["create"], before=None, after={"vlan": 20})),
        ({"vlan": 20}, _resource_change(
            actions=["no-op"], before={"vlan": 20}, after={"vlan": 20})),
        ({"vlan": 20}, _resource_change(
            actions=["delete", "create"], before={"vlan": 10}, after={"vlan": 20})),
    ],
    ids=[
        "update-ends-elsewhere", "update-of-nothing", "delete-of-present",
        "delete-without-before", "create", "no-op", "replace",
    ],
)
def test_drift_that_does_not_describe_this_refresh_is_rejected(prior, drift):
    changes = (
        [_resource_change(actions=["no-op"], before=prior, after=prior)]
        if prior is not None
        else []
    )

    raw = _refreshed_plan(prior=prior, changes=changes, drift=[drift])

    assert _rejection(raw) == "invalid plan document (resource_drift): invalid document"


def test_duplicate_drift_entries_are_rejected():
    entry = _resource_change(actions=["delete"], before={"vlan": 10}, after=None)

    assert _rejection(_refreshed_plan(drift=[entry, entry])) == (
        "invalid plan document (resource_drift): invalid document"
    )


def test_duplicate_planned_changes_are_rejected():
    entry = _resource_change(actions=["create"], before=None, after={"vlan": 10})

    assert _rejection(_refreshed_plan(changes=[entry, entry])) == (
        "invalid plan document (resource_changes): invalid document"
    )


def test_change_that_does_not_start_from_the_refreshed_object_is_rejected():
    # What a plan read against the previous run instead of the refresh would
    # look like: nothing downstream could tell its live side from its base.
    raw = _refreshed_plan(
        prior={"vlan": 10},
        changes=[_resource_change(
            actions=["update"], before={"vlan": 20}, after={"vlan": 10})],
    )

    assert _rejection(raw) == "invalid plan document (resource_changes): invalid document"


def test_data_source_read_is_not_held_to_the_managed_refresh_rule():
    row = {
        "address": "data.unifi_network.lan",
        "mode": "data",
        "type": "unifi_network",
        "name": "lan",
    }
    raw = {
        "format_version": "1.2",
        "errored": False,
        "prior_state": _state_document_with_resource({**row, "values": {"vlan": 10}}),
        "resource_changes": [{**row, "change": {
            "actions": ["read"], "before": None, "after": {"vlan": 20},
            "after_unknown": {},
        }}],
    }

    plan = parse_plan_document(raw)

    assert plan.plan_time_live == (
        (parse_opentofu_address("data.unifi_network.lan"), freeze_value({"vlan": 10})),
    )


def test_plan_diagnostics_keep_only_errors_and_their_addresses():
    """Catches warnings or UI messages being read as plan failures."""
    from ubitofu.tofu_json import PlanDiagnostic, parse_plan_diagnostics

    def message(kind, **diagnostic):
        body = {"type": kind, "diagnostic": diagnostic} if diagnostic else {"type": kind}
        return json.dumps(body)

    stream = "\n".join(
        [
            message("version"),
            "",
            "   ",
            json.dumps(["not", "a", "message"]),
            message("diagnostic", severity="warning", summary="Deprecated"),
            message("diagnostic", severity="error", summary="Broken", address=""),
            message("diagnostic", severity="error", summary="Stale", address="unifi_wlan.a"),
            message("diagnostic", severity="error", summary="Unscoped"),
        ]
    )

    assert parse_plan_diagnostics(stream) == (
        PlanDiagnostic("Broken", None),
        PlanDiagnostic("Stale", "unifi_wlan.a"),
        PlanDiagnostic("Unscoped", None),
    )


@pytest.mark.parametrize(
    ("line", "field", "reason"),
    [
        ("{not json", "json", "malformed JSON"),
        ('{"type":"diagnostic"}', "diagnostic", "invalid document"),
        ('{"type":"diagnostic","diagnostic":["x"]}', "diagnostic", "invalid document"),
        (
            '{"type":"diagnostic","diagnostic":{"severity":"error"}}',
            "diagnostic",
            "invalid document",
        ),
        (
            '{"type":"diagnostic","diagnostic":{"severity":"warning","summary":"s","address":1}}',
            "diagnostic",
            "invalid document",
        ),
    ],
)
def test_plan_diagnostics_reject_malformed_messages(line, field, reason):
    from ubitofu.tofu_json import parse_plan_diagnostics

    with pytest.raises(ExternalDocumentError) as caught:
        parse_plan_diagnostics(line)
    assert (caught.value.kind, caught.value.field, caught.value.reason) == ("plan", field, reason)


def _pulled(*resources):
    return {
        "version": 4,
        "terraform_version": "1.12.0",
        "serial": 1,
        "lineage": "8d3b1c55-0e2f-4b8e-9b3a-6f1d2c4e5a70",
        "outputs": {},
        "resources": list(resources),
    }


def _pulled_resource(instances, **fields):
    return {
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "provider": 'provider["registry.terraform.io/jamesbraid/unifi"]',
        "instances": instances,
        **fields,
    }


def test_pulled_state_reads_instances_stored_under_any_schema_version():
    """Catches raw state being held to the installed provider's schema versions.

    0.101.2 stored unifi_device under schema version 2, and later releases
    serve version 3, which is exactly what `tofu show -json` refuses.
    """
    state = parse_pulled_state(_pulled(
        _pulled_resource(
            [{
                "schema_version": 2,
                "attributes": {"id": "a1", "name": "LAN"},
                "sensitive_attributes": [],
                "identity_schema_version": 0,
                "identity": {"id": "a1"},
            }],
            type="unifi_device",
            name="basement_lab",
        ),
        _pulled_resource(
            [{"schema_version": 0, "attributes": {"id": "z1"}}],
            mode="data",
            type="unifi_firewall_zone",
            name="internal",
        ),
    ))

    device = parse_opentofu_address("unifi_device.basement_lab")
    assert state.resources == (
        (
            parse_opentofu_address("data.unifi_firewall_zone.internal"),
            FrozenObject((("id", "z1"),)),
        ),
        (device, FrozenObject((("id", "a1"), ("name", "LAN")))),
    )
    assert state.sensitive_values == ()
    assert state.identities == ((device, FrozenObject((("id", "a1"),))),)


def test_pulled_state_builds_the_address_show_json_would_name():
    """Catches an index or module path rendered differently from OpenTofu's own."""
    state = parse_pulled_state(_pulled(
        _pulled_resource(
            [{"index_key": 0, "attributes": {}}, {"index_key": 'näme "q"', "attributes": {}}],
            module='module.site["eu"]',
        ),
        _pulled_resource([{"attributes": {}}, {"deposed": "00aa", "attributes": {}}]),
    ))

    assert [(address.absolute, address.deposed) for address, _ in state.resources] == [
        ('module.site["eu"].unifi_network.lan["näme \\"q\\""]', None),
        ('module.site["eu"].unifi_network.lan[0]', None),
        ("unifi_network.lan", None),
        ("unifi_network.lan", "00aa"),
    ]
    assert [address.index for address, _ in state.resources] == ['näme "q"', 0, None, None]


def test_pulled_state_without_state_or_resources_is_empty():
    """Catches a workdir with no state yet failing rekey."""
    document = _pulled()
    del document["resources"]

    assert parse_pulled_state(None).resources == ()
    assert parse_pulled_state(_pulled()).resources == ()
    assert parse_pulled_state(document).resources == ()


@pytest.mark.parametrize(
    ("document", "field", "reason"),
    [
        ([], "document", "invalid document"),
        ({"resources": []}, "version", "unsupported format version"),
        ({"version": 3, "resources": []}, "version", "unsupported format version"),
        ({"version": "4", "resources": []}, "version", "unsupported format version"),
        ({"version": 4, "resources": {}}, "resources", "invalid document"),
        (_pulled("x"), "resource", "invalid document"),
        (
            _pulled({"mode": "managed", "type": "t", "name": "n"}),
            "instances",
            "invalid document",
        ),
        (_pulled(_pulled_resource({})), "instances", "invalid document"),
        (_pulled(_pulled_resource(["x"])), "instance", "invalid document"),
        (_pulled(_pulled_resource([{}])), "attributes", "invalid document"),
        (_pulled(_pulled_resource([{"attributes": []}])), "attributes", "invalid document"),
        (
            _pulled(_pulled_resource([{"attributes": {}, "identity": "x"}])),
            "identity",
            "invalid document",
        ),
        (
            _pulled(_pulled_resource([{"attributes": {}}, {"attributes": {}}])),
            "address",
            "invalid document",
        ),
    ],
)
def test_pulled_state_rejects_malformed_documents(document, field, reason):
    with pytest.raises(ExternalDocumentError) as caught:
        parse_pulled_state(document)
    assert (caught.value.kind, caught.value.field, caught.value.reason) == (
        "state",
        field,
        reason,
    )


@pytest.mark.parametrize(
    ("fields", "instance"),
    [
        ({"module": 1}, {}),
        ({"module": ""}, {}),
        ({"module": "module.a.data"}, {}),
        ({"module": "data"}, {}),
        ({"mode": "list"}, {}),
        ({"type": None}, {}),
        ({"name": 1}, {}),
        ({"name": "lan[0]"}, {}),
        ({"name": "lan.x"}, {}),
        ({}, {"index_key": 1.5}),
        ({}, {"index_key": True}),
        ({}, {"index_key": -1}),
        ({}, {"deposed": 1}),
    ],
)
def test_pulled_state_rejects_fields_that_do_not_make_one_address(fields, instance):
    """Catches an instance landing on an address other than the one state names."""
    document = _pulled(_pulled_resource([{"attributes": {}, **instance}], **fields))

    with pytest.raises(ExternalDocumentError) as caught:
        parse_pulled_state(document)
    assert (caught.value.kind, caught.value.field, caught.value.reason) == (
        "state",
        "address",
        "invalid document",
    )


@pytest.mark.skipif(shutil.which("tofu") is None, reason="OpenTofu is not installed")
def test_installed_opentofu_state_pull_matches_show_json(tmp_path):
    """Catches the raw-state reader disagreeing with OpenTofu on an address or value."""
    (tmp_path / "main.tf").write_text(
        'terraform { required_version = ">= 1.12.0" }\n'
        'resource "terraform_data" "counted" {\n'
        "  count = 2\n"
        '  input = { n = count.index, tags = ["x"] }\n'
        "}\n"
        'resource "terraform_data" "each" {\n'
        '  for_each = toset(["a", "b c"])\n'
        "  input    = each.key\n"
        "}\n"
    )

    def run(*arguments):
        return subprocess.run(
            ("tofu", *arguments),
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    run("init", "-backend=false", "-input=false")
    run("apply", "-input=false", "-auto-approve")

    pulled = parse_pulled_state(json.loads(run("state", "pull")))
    shown = parse_state_document(json.loads(run("show", "-json")))

    def ids(state):
        return [
            (address, dict(values.items)["id"]) for address, values in state.resources
        ]

    assert len(pulled.resources) == 4
    assert ids(pulled) == ids(shown)
    assert pulled.identities == shown.identities
    # Raw state keeps a dynamically typed value wrapped with its type, where
    # show -json unwraps it. The UniFi provider declares no dynamic attribute.
    raw_input = dict(pulled.resources[0][1].items)["input"]
    assert isinstance(raw_input, FrozenObject)
    assert dict(raw_input.items)["value"] == dict(shown.resources[0][1].items)["input"]
