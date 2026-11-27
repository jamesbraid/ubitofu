# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Tests for pointing generated HCL at enumerated objects by reference."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from ubitofu.coverage import CoverageReport
from ubitofu.enumerator import enumerate_controller
from ubitofu.file_transaction import prepare_transaction
from ubitofu.generate import GeneratedResource, GenerateSnapshot, render_generate
from ubitofu.id_migration import ReferenceReplacement
from ubitofu.import_emitter import assign_slugs
from ubitofu.manifest import MANIFEST
from ubitofu.module_index import IndexedImport, ModuleIndex, index_effective_module
from ubitofu.outcomes import opaque_reference, reconcile_outcome, render_json
from ubitofu.reconcile_model import (
    AppendImport,
    AppendResource,
    ControllerObject,
    ControllerSnapshot,
    Disposition,
    FileIdentity,
    LifecyclePolicy,
    ProviderSchema,
    ReasonCode,
    ReconcilePlan,
    ReconcileSnapshot,
    ResourceDecision,
    ResourceObservation,
    SourceResource,
    parse_opentofu_address,
)
from ubitofu.reconcile_renderer import ReconcilePreview, render_reconcile
from ubitofu.references import (
    BrokenEdge,
    ManagedObject,
    _break_cycles,
    _existing_edges,
    _string_leaf,
    importing_object,
    managed_object,
    plan_references,
    reference_targets,
)
from ubitofu.tofu_json import parse_provider_schema
from ubitofu.values import FrozenObject, freeze_value

_FIXTURES = Path(__file__).parent / "fixtures" / "references"
_SCHEMA = parse_provider_schema(json.loads((_FIXTURES / "schema.json").read_text()))
_ZONES = "v2/api/site/{site}/firewall/zone"
_NETWORKS = "rest/networkconf"
_MAC = "02:00:00:00:00:01"
_HEX = {
    "zone_iot": "a10000000000000000000001",
    "zone_internal": "a10000000000000000000002",
    "zone_external": "a10000000000000000000003",
    "net_lan": "a20000000000000000000001",
    "net_iot": "a20000000000000000000002",
    "net_visitors": "a20000000000000000000003",
    "net_guest_a": "a20000000000000000000004",
    "net_guest_b": "a20000000000000000000005",
    "net_wg": "a20000000000000000000006",
    "peer": "a30000000000000000000001",
    "policy": "a40000000000000000000001",
    "wlan": "a50000000000000000000001",
    "group_default": "a60000000000000000000001",
    "radius_default": "a70000000000000000000001",
    "ap_default": "a80000000000000000000001",
    "device": "a90000000000000000000001",
    "stale": "af0000000000000000000099",
}
# Network 11 shape: same objects, every id re-keyed to a UUID.
_UUID = {
    name: f"{value[:8]}-0000-4000-8000-{value[12:24]}" for name, value in _HEX.items()
}


def _object(value: dict[str, object]) -> FrozenObject:
    frozen = freeze_value(value)
    assert isinstance(frozen, FrozenObject)
    return frozen


def _schema_block(resource_type: str) -> dict[str, object]:
    schema = dict(_SCHEMA.resources)[resource_type]
    block = json.loads(json.dumps(_thaw(schema)))["block"]
    assert isinstance(block, dict)
    return block


def _thaw(value: object) -> object:
    if isinstance(value, FrozenObject):
        return {key: _thaw(item) for key, item in value.items}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


class _Controller:
    site = "default"

    def __init__(self, ids: dict[str, str]) -> None:
        i = ids
        self._collections: dict[str, list[dict[str, object]]] = {
            _NETWORKS: [
                {"_id": i["net_lan"], "name": "LAN", "purpose": "corporate"},
                {"_id": i["net_iot"], "name": "IoT", "purpose": "corporate"},
                {"_id": i["net_visitors"], "name": "Visitors", "purpose": "guest"},
                {"_id": i["net_guest_a"], "name": "Guest", "purpose": "guest"},
                {"_id": i["net_guest_b"], "name": "Guest", "purpose": "guest"},
                {
                    "_id": i["net_wg"],
                    "name": "WireGuard",
                    "purpose": "remote-user-vpn",
                    "vpn_type": "wireguard-server",
                },
            ],
            _ZONES: [
                {"_id": i["zone_iot"], "name": "IoT", "default_zone": False},
                {"_id": i["zone_internal"], "name": "Internal", "default_zone": True},
                {"_id": i["zone_external"], "name": "External", "default_zone": True},
            ],
            "v2/api/site/{site}/firewall-policies": [
                {"_id": i["policy"], "name": "IoT to LAN", "predefined": False}
            ],
            "rest/wlanconf": [{"_id": i["wlan"], "name": "IoT"}],
            "rest/usergroup": [
                {"_id": i["group_default"], "name": "Default", "attr_no_delete": True}
            ],
            "rest/radiusprofile": [
                {"_id": i["radius_default"], "name": "Default", "attr_no_delete": True}
            ],
            "v2/api/site/{site}/apgroups": [
                {"_id": i["ap_default"], "name": "All APs", "attr_no_delete": True}
            ],
            f"v2/api/site/{{site}}/wireguard/{i['net_wg']}/users": [
                {"_id": i["peer"], "name": "laptop"}
            ],
            "stat/device": [
                {"_id": i["device"], "mac": _MAC, "name": "switch", "adopted": True}
            ],
        }

    def collection(self, endpoint: str) -> list[dict[str, object]]:
        return self._collections.get(endpoint, [])


def _values(ids: dict[str, str]) -> dict[str, dict[str, object]]:
    i = ids
    return {
        "unifi_network.lan": {
            "id": i["net_lan"],
            "name": "LAN",
            "purpose": "corporate",
            "firewall_zone_id": i["zone_internal"],
        },
        "unifi_network.iot": {
            "id": i["net_iot"],
            "name": "IoT",
            "purpose": "corporate",
            "firewall_zone_id": i["zone_iot"],
        },
        "unifi_vpn_server.wireguard": {
            "id": i["net_wg"],
            "name": "WireGuard",
            "subnet": "192.0.2.1/24",
        },
        "unifi_firewall_zone.iot": {
            "id": i["zone_iot"],
            "name": "IoT",
            "network_ids": [i["net_iot"]],
            "zone_key": "",
        },
        "unifi_firewall_policy.iot_to_lan": {
            "id": i["policy"],
            "name": "IoT to LAN",
            "action": "ALLOW",
            "source": {
                "matching_target": "NETWORK",
                "zone_id": i["zone_iot"],
                "network_ids": [i["net_iot"]],
            },
            "destination": {
                "matching_target": "NETWORK",
                "zone_id": i["zone_internal"],
                # The last two are a stale id and a name the provider cannot
                # tell apart, so both must stay literal.
                "network_ids": [i["net_lan"], i["net_visitors"], i["stale"], i["net_guest_a"]],
            },
        },
        "unifi_wlan.iot": {
            "id": i["wlan"],
            "name": "IoT",
            "security": "open",
            "network_id": i["net_iot"],
            "user_group_id": i["group_default"],
            "radius_profile_id": i["radius_default"],
            "ap_group_ids": [i["ap_default"]],
        },
        "unifi_wireguard_peer.laptop": {
            "id": i["peer"],
            "name": "laptop",
            "network_id": i["net_wg"],
            "interface_ip": "192.0.2.2",
            "public_key": "synthetic-public-key",
        },
        "unifi_device.switch": {
            "id": i["device"],
            "mac": _MAC,
            "name": "switch",
            "mgmt_network_id": i["net_lan"],
            "port_override": [{"index": 1, "native_networkconf_id": i["net_iot"]}],
        },
    }


def _snapshot(ids: dict[str, str], module: ModuleIndex | None = None) -> GenerateSnapshot:
    types = {
        "unifi_network",
        "unifi_vpn_server",
        "unifi_firewall_zone",
        "unifi_firewall_policy",
        "unifi_wlan",
        "unifi_wireguard_peer",
        "unifi_device",
        "unifi_client_qos_rate",
        "unifi_radius_profile",
        "unifi_ap_group",
    }
    enumeration = enumerate_controller(
        _Controller(ids),  # type: ignore[arg-type]
        manifest=[spec for spec in MANIFEST if spec.resource_type in types],
        capture_records=True,
    )
    assigned = assign_slugs(
        sorted(
            enumeration.targets,
            key=lambda item: (item.resource_type, item.import_id, item.name_hint),
        )
    )
    imports = tuple(
        sorted(
            (
                IndexedImport(
                    f"{target.resource_type}.{slug}",
                    target.import_id,
                    PurePosixPath("imports.tf"),
                )
                for target, slug in assigned
            ),
            key=lambda item: item.address,
        )
    )
    values = _values(ids)
    assert sorted(values) == [item.address for item in imports]
    return GenerateSnapshot(
        controller=ControllerSnapshot((), (), "a" * 64),
        schema=_SCHEMA,
        module=ModuleIndex((), (), (), (), ()) if module is None else module,
        imports=imports,
        variables=(),
        coverage=(),
        coverage_report=CoverageReport(),
        source_identities=(),
        resources=tuple(
            GeneratedResource(
                address,
                address.split(".")[0],
                address.split(".")[1],
                _object(values[address]),
            )
            for address in sorted(values)
        ),
        objects=tuple(enumeration.objects),
    )


def _candidates(snapshot: GenerateSnapshot) -> dict[str, bytes]:
    preview = render_generate(snapshot)
    assert preview.blocked is False
    return {
        item.relative_path.as_posix(): item.candidate or b""
        for item in preview.candidates
    }


@pytest.mark.parametrize(("flavor", "ids"), [("hex", _HEX), ("uuid", _UUID)])
def test_generated_module_matches_golden_references(flavor: str, ids: dict[str, str]) -> None:
    """Catches a literal id surviving where a reference or lookup belongs, per id shape."""
    candidates = _candidates(_snapshot(ids))

    for name in ("generated.tf", "imports.tf"):
        expected = (_FIXTURES / flavor / name).read_bytes()
        assert candidates[name] == expected, name


@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_generated_module_reports_every_literal_it_keeps(ids: dict[str, str]) -> None:
    """Catches keeping a literal id without saying which attribute and why."""
    preview = render_generate(_snapshot(ids))

    assert [
        (item.reason_code, item.address, item.attribute_paths)
        for item in preview.findings
        if item.reason_code != "generation_preview"
    ] == [
        (
            "unmapped_object_id",
            "unifi_firewall_policy.iot_to_lan",
            (("destination", "network_ids", 2),),
        ),
        (
            "unresolvable_object_id",
            "unifi_firewall_policy.iot_to_lan",
            (("destination", "network_ids", 3),),
        ),
        ("reference_cycle_broken", "unifi_network.iot", (("firewall_zone_id",),)),
    ]
    assert all(item.severity != "blocking" for item in preview.findings)


def test_generated_references_leave_import_ids_literal() -> None:
    """Catches the reference rewrite reaching into import blocks."""
    imports = _candidates(_snapshot(_UUID))["imports.tf"].decode()

    assert f'id = "{_UUID["net_wg"]}:{_UUID["peer"]}"' in imports
    assert f'id = "{_UUID["zone_iot"]}"' in imports
    assert ".id" not in imports


def test_operator_sources_are_neither_rewritten_nor_reported(tmp_path: Path) -> None:
    """Catches generation editing or reporting ids in files the operator owns."""
    source = (
        'resource "terraform_data" "note" {\n'
        f'  input = "{_HEX["zone_iot"]}"\n'
        "}\n\n"
        # A schema attribute that could hold a reference, were it generation's.
        'resource "unifi_wlan" "operator" {\n'
        f'  network_id = "{_HEX["net_iot"]}"\n'
        "}\n"
    ).encode()
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)

    preview = render_generate(_snapshot(_HEX, module))

    assert preview.blocked is False
    assert PurePosixPath("main.tf") not in preview.changed_paths
    assert {"terraform_data.note", "unifi_wlan.operator"}.isdisjoint(
        item.address for item in preview.findings
    )


def test_reference_failures_block_generation(tmp_path: Path) -> None:
    """Catches committing a module whose references could not be planned."""
    snapshot = _snapshot(_HEX)
    duplicate = GeneratedResource(
        "unifi_network.copy",
        "unifi_network",
        "copy",
        _object({"id": _HEX["net_lan"], "name": "copy"}),
    )
    broken = GenerateSnapshot(
        **{
            **snapshot.__dict__,
            "resources": (*snapshot.resources, duplicate),
            "imports": (
                *snapshot.imports,
                IndexedImport("unifi_network.copy", _HEX["net_lan"], PurePosixPath("imports.tf")),
            ),
        }
    )

    preview = render_generate(broken)

    assert preview.blocked is True
    assert preview.candidates == ()
    assert [(item.reason_code, item.address) for item in preview.findings] == [
        ("generation_blocked", opaque_reference("generate-blocker:references"))
    ]


def test_resource_without_an_import_is_never_a_reference_target() -> None:
    """Catches crashing on, or pointing references at, a resource nothing imports."""
    snapshot = _snapshot(_HEX)
    unimported = GenerateSnapshot(
        **{
            **snapshot.__dict__,
            "imports": tuple(
                item for item in snapshot.imports if item.address != "unifi_wireguard_peer.laptop"
            ),
        }
    )

    preview = render_generate(unimported)

    assert preview.blocked is False
    generated = next(
        item.candidate or b""
        for item in preview.candidates
        if item.relative_path == PurePosixPath("generated.tf")
    )
    assert b"unifi_wireguard_peer.laptop.id" not in generated


def test_managed_identity_follows_the_id_rule_and_the_provider_id() -> None:
    """Catches referencing a resource whose provider id is not the id others store."""

    def identity(resource_type: str, import_id: str, provider_id: object) -> str | None:
        found = managed_object(
            address=f"{resource_type}.x",
            resource_type=resource_type,
            import_id=import_id,
            values=_object({"id": provider_id}),
        )
        return None if found is None else found.provider_id

    hex_id, peer = _HEX["net_lan"], _HEX["peer"]
    assert identity("unifi_network", hex_id, hex_id) == hex_id
    assert identity("unifi_network", _UUID["net_lan"], _UUID["net_lan"]) == _UUID["net_lan"]
    assert identity("unifi_wireguard_peer", f"{hex_id}:{peer}", peer) == peer
    assert identity("unifi_wireguard_peer", f"default:{hex_id}:{peer}", peer) == peer
    # The provider may report the composite itself; then .id is not the peer id.
    assert identity("unifi_wireguard_peer", f"{hex_id}:{peer}", f"{hex_id}:{peer}") is None
    assert identity("unifi_network", hex_id, _HEX["net_iot"]) is None
    assert identity("unifi_network", hex_id, None) is None
    assert identity("unifi_network", "synthetic-id", "synthetic-id") is None
    # MAC-keyed and singleton resources are never referenced by object id.
    assert identity("unifi_device", _MAC, hex_id) is None
    assert identity("unifi_device", hex_id, hex_id) is None
    assert identity("unifi_client", _MAC, _MAC) is None
    assert identity("unifi_setting", "default", "default") is None
    assert identity("unifi_unknown", hex_id, hex_id) is None
    assert managed_object(
        address="unifi_wireguard_peer.laptop",
        resource_type="unifi_wireguard_peer",
        import_id=f"{hex_id}:{peer}",
        values=_object({"id": peer}),
    ) == ManagedObject(
        "unifi_wireguard_peer.laptop", "unifi_wireguard_peer", f"{hex_id}:{peer}", peer
    )


def test_an_importing_resource_takes_its_object_id_from_the_import_id() -> None:
    """Catches referencing an appended resource by an id its import will not give it."""

    def identity(resource_type: str, import_id: str) -> ManagedObject | None:
        return importing_object(
            address=f"{resource_type}.x", resource_type=resource_type, import_id=import_id
        )

    hex_id, peer = _HEX["net_lan"], _HEX["peer"]
    assert identity("unifi_network", hex_id) == ManagedObject(
        "unifi_network.x", "unifi_network", hex_id, hex_id
    )
    assert identity("unifi_wireguard_peer", f"{hex_id}:{peer}") == ManagedObject(
        "unifi_wireguard_peer.x", "unifi_wireguard_peer", f"{hex_id}:{peer}", peer
    )
    assert identity("unifi_network", "synthetic-id") is None
    assert identity("unifi_device", hex_id) is None
    assert identity("unifi_unknown", hex_id) is None


def test_an_object_imported_twice_is_rejected() -> None:
    """Catches two resources silently competing for one object's references."""
    zone = _HEX["zone_iot"]
    with pytest.raises(ValueError, match=rf"^object id {zone} is imported twice$"):
        reference_targets(
            managed=[
                ManagedObject("unifi_firewall_zone.a", "unifi_firewall_zone", zone, zone),
                ManagedObject("unifi_firewall_zone.b", "unifi_firewall_zone", zone, zone),
            ],
            objects=[],
            schema=_SCHEMA,
        )


def test_enumeration_captures_each_endpoint_object_once() -> None:
    """Catches shared endpoints listing an object once per manifest type."""
    enumeration = enumerate_controller(
        _Controller(_HEX),  # type: ignore[arg-type]
        manifest=[spec for spec in MANIFEST if spec.endpoint in {_NETWORKS, "stat/device"}],
        capture_records=True,
    )

    networks = [item for item in enumeration.objects if item.endpoint == _NETWORKS]
    assert [item.object_id for item in networks] == [
        _HEX["net_lan"],
        _HEX["net_iot"],
        _HEX["net_visitors"],
        _HEX["net_guest_a"],
        _HEX["net_guest_b"],
        _HEX["net_wg"],
    ]
    assert {item.resource_types for item in networks} == {
        (
            "unifi_network",
            "unifi_site_to_site_vpn",
            "unifi_vpn_client",
            "unifi_vpn_server",
            "unifi_wan",
        )
    }
    assert all(item.site == "default" for item in networks)
    # Devices are keyed by MAC, so their object ids are never reference targets.
    assert {item.endpoint for item in enumeration.objects} == {_NETWORKS}
    assert (
        enumerate_controller(
            _Controller(_HEX),  # type: ignore[arg-type]
            manifest=[spec for spec in MANIFEST if spec.endpoint == _NETWORKS],
        ).objects
        == []
    )


def _objects(*rows: tuple[str, tuple[str, ...], str, str | None]) -> list[ControllerObject]:
    return [
        ControllerObject(endpoint, types, object_id, name, "default")
        for endpoint, types, object_id, name in rows
    ]


def test_unmanaged_objects_get_a_name_lookup_only_when_one_is_unambiguous() -> None:
    """Catches inventing a data source, or one that could find a different object."""
    zones = ("unifi_firewall_zone",)
    accounts = ("unifi_radius_user",)
    targets = reference_targets(
        managed=[
            ManagedObject("unifi_firewall_zone.iot", "unifi_firewall_zone", "z1", _HEX["zone_iot"])
        ],
        objects=_objects(
            (_ZONES, zones, _HEX["zone_iot"], "IoT"),
            (_ZONES, zones, _HEX["zone_internal"], "Internal"),
            (_ZONES, zones, _HEX["zone_external"], "Internal"),
            (_ZONES, zones, _HEX["stale"], None),
            (_ZONES, zones, "not-an-object-id", "Elsewhere"),
            ("v2/api/site/{site}/firewall-policies", ("unifi_firewall_policy",), _HEX["policy"],
             "Policy"),
            ("rest/account", accounts, _HEX["peer"], "Radius"),
            ("rest/user", ("unifi_client",), _HEX["device"], "Client"),
        ),
        schema=_SCHEMA,
    )

    assert dict(targets.mapping)[_HEX["zone_iot"]] == ReferenceReplacement(
        "unifi_firewall_zone.iot.id", import_id=_HEX["zone_iot"]
    )
    assert targets.lookups == ()
    # Two zones named Internal, no name, no served data source, or a data
    # source that looks up by MAC: none of them can be found by name.
    assert targets.unresolvable == frozenset(
        {
            _HEX["zone_internal"],
            _HEX["zone_external"],
            _HEX["stale"],
            _HEX["policy"],
            _HEX["peer"],
            _HEX["device"],
        }
    )


def test_lookups_name_their_blocks_from_the_object_name_and_carry_the_site() -> None:
    """Catches lookup labels that move with the ids or ignore the enumerated site."""
    zones = ("unifi_firewall_zone",)
    targets = reference_targets(
        managed=[],
        objects=_objects(
            (_ZONES, zones, _UUID["zone_internal"], "Internal"),
            (_ZONES, zones, _UUID["zone_external"], "external"),
            (_ZONES, zones, _UUID["zone_iot"], "External!"),
            (_ZONES, zones, _UUID["zone_internal"], "Internal"),
        ),
        schema=_SCHEMA,
    )

    assert {item.arguments for _, item in targets.lookups} == {
        (("name", "Internal"), ("site", "default")),
        (("name", "external"), ("site", "default")),
        (("name", "External!"), ("site", "default")),
    }
    by_id = dict(targets.lookups)
    assert by_id[_UUID["zone_iot"]].address == "data.unifi_firewall_zone.external"
    assert by_id[_UUID["zone_external"]].address == "data.unifi_firewall_zone.external_2"
    assert by_id[_UUID["zone_internal"]].address == "data.unifi_firewall_zone.internal"
    assert dict(targets.mapping)[_UUID["zone_internal"]] == ReferenceReplacement(
        "data.unifi_firewall_zone.internal.id"
    )


def test_lookup_slugs_follow_the_object_name_not_its_id() -> None:
    """Catches lookup labels that swap when the controller re-keys its objects."""
    zones = ("unifi_firewall_zone",)
    targets = reference_targets(
        managed=[],
        objects=_objects(
            (_ZONES, zones, _HEX["zone_iot"], "iot"),
            (_ZONES, zones, _HEX["zone_internal"], "IoT"),
        ),
        schema=_SCHEMA,
    )

    assert {item.arguments[0][1]: item.address for _, item in targets.lookups} == {
        "IoT": "data.unifi_firewall_zone.iot",
        "iot": "data.unifi_firewall_zone.iot_2",
    }


def test_lookup_argument_comes_from_the_data_source_schema() -> None:
    """Catches a lookup by name against a data source that does not look up by name."""

    def schema(attributes: dict[str, object]) -> ProviderSchema:
        return ProviderSchema(
            (), (("unifi_thing", _object({"block": {"attributes": attributes}})),)
        )

    def lookups(attributes: dict[str, object]) -> list[tuple[tuple[str, str], ...]]:
        targets = reference_targets(
            managed=[],
            objects=_objects(("rest/thing", ("unifi_thing",), _HEX["policy"], "Thing")),
            schema=schema(attributes),
        )
        return [item.arguments for _, item in targets.lookups]

    name = {"type": "string", "required": True}
    optional_name = {"type": "string", "optional": True, "computed": True}
    site = {"type": "string", "optional": True}
    assert lookups({"name": name}) == [(("name", "Thing"),)]
    assert lookups({"name": name, "site": site}) == [(("name", "Thing"), ("site", "default"))]
    assert lookups({"name": optional_name, "id": optional_name}) == [(("name", "Thing"),)]
    assert lookups({"name": name, "mac": name}) == []
    assert lookups({"mac": name}) == []
    assert lookups({"id": optional_name}) == []
    assert lookups({"name": {"type": "string", "computed": True}}) == []
    # A data source with no attributes at all has nothing to look up by.
    attributeless = reference_targets(
        managed=[],
        objects=_objects(("rest/thing", ("unifi_thing",), _HEX["policy"], "Thing")),
        schema=ProviderSchema((), (("unifi_thing", _object({"block": {}})),)),
    )
    assert attributeless.lookups == ()
    assert attributeless.unresolvable == frozenset({_HEX["policy"]})


@pytest.mark.parametrize(
    ("resource_type", "path", "eligible"),
    [
        ("unifi_network", ("firewall_zone_id",), True),
        ("unifi_network", ("name",), True),
        ("unifi_firewall_zone", ("network_ids", 0), True),
        ("unifi_firewall_zone", ("network_ids",), False),
        ("unifi_firewall_zone", ("zone_key",), False),
        ("unifi_firewall_zone", ("id",), False),
        ("unifi_firewall_policy", ("source", "zone_id"), True),
        ("unifi_firewall_policy", ("destination", "network_ids", 1), True),
        ("unifi_firewall_policy", ("source", "missing"), False),
        ("unifi_firewall_policy", ("source",), False),
        ("unifi_firewall_policy", ("index",), False),
        ("unifi_wlan", ("passphrase",), False),
        ("unifi_wlan", ("ap_group_ids", 0), True),
        ("unifi_wlan", ("private_preshared_keys", 0, "network_id"), True),
        ("unifi_wlan", ("private_preshared_keys", "x", "network_id"), False),
        ("unifi_wlan", ("private_preshared_keys", 0, "password"), False),
        ("unifi_wlan", ("network_id", 0), False),
        ("unifi_wlan", ("minrate_ng_data_rate_kbps",), False),
        ("unifi_device", ("port_override", "native_networkconf_id"), True),
        ("unifi_device", ("port_override", "tagged_networkconf_ids", 0), True),
        ("unifi_device", ("port_override", "index"), False),
        ("unifi_device", ("port_override",), False),
        ("unifi_device", (0,), False),
        ("unifi_device", (), False),
    ],
)
def test_only_writable_plain_string_attributes_can_hold_references(
    resource_type: str, path: tuple[str | int, ...], eligible: bool
) -> None:
    """Catches rewriting a sensitive, computed-only or non-string value."""
    assert (_string_leaf(_schema_block(resource_type), path) is not None) is eligible


def test_string_leaf_follows_object_maps_and_map_nesting() -> None:
    """Catches reaching into a map or past the end of an object type."""
    block = {
        "attributes": {
            "rules": {
                "type": ["list", ["object", {"zone_id": "string", "port": "number"}]],
                "optional": True,
            },
            "labels": {"type": ["map", "string"], "optional": True},
            "byname": {
                "optional": True,
                "nested_type": {
                    "nesting_mode": "map",
                    "attributes": {"zone_id": {"type": "string", "optional": True}},
                },
            },
            "secret": {"type": "string", "optional": True, "sensitive": True},
        },
        "block_types": {
            "keyed": {
                "nesting_mode": "map",
                "block": {"attributes": {"zone_id": {"type": "string", "optional": True}}},
            }
        },
    }

    assert _string_leaf(block, ("rules", 0, "zone_id")) is not None
    assert _string_leaf(block, ("rules", 0, "port")) is None
    assert _string_leaf(block, ("rules", 0, "other")) is None
    assert _string_leaf(block, ("rules", "zone_id")) is None
    assert _string_leaf(block, ("labels", "a")) is None
    assert _string_leaf(block, ("byname", "a", "zone_id")) is not None
    assert _string_leaf(block, ("byname", 0, "zone_id")) is None
    assert _string_leaf(block, ("secret",)) is None
    assert _string_leaf(block, ("keyed", "zone_id")) is None


def test_string_leaf_needs_the_exact_depth_and_an_indexable_collection() -> None:
    """Catches a reference into a map by position, a set without one, or past a leaf."""
    zone_id = {"type": "string", "optional": True}
    block = {
        "block_types": {
            "outer": {"nesting_mode": "list", "block": {"attributes": {"zone_id": zone_id}}},
        },
    }
    nested = {
        "attributes": {
            "members": {
                "optional": True,
                "nested_type": {"nesting_mode": "set", "attributes": {"zone_id": zone_id}},
            },
            "rule": {"type": ["object", {"zone_id": "string"}], "optional": True},
            "labels": {"type": ["map", "string"], "optional": True},
        },
    }

    assert _string_leaf(block, ("outer", "zone_id")) == zone_id
    assert _string_leaf(nested, ("members", 0, "zone_id")) == zone_id
    assert _string_leaf(nested, ("members", "zone_id")) is None
    assert _string_leaf(nested, ("rule", "zone_id")) is not None
    assert _string_leaf(nested, ("rule", "zone_id", "x")) is None
    assert _string_leaf(nested, ("labels", 0)) is None
    # A map key that happens to spell a type name is still just a map key.
    assert _string_leaf(nested, ("labels", "string")) is None


def _leaves(
    flags: dict[tuple[str, tuple[str | int, ...]], dict[str, object]],
) -> object:
    return lambda owner, path: flags.get((owner, path))


def test_cycle_breaks_the_backlink_and_keeps_the_owning_side() -> None:
    """Catches breaking the zone's membership list instead of the network's mirror."""
    oc = {"optional": True, "computed": True}
    edges = {
        ("unifi_firewall_zone.iot", "unifi_network.iot"): (("network_ids", 0),),
        ("unifi_network.iot", "unifi_firewall_zone.iot"): (("firewall_zone_id",),),
    }
    leaves = _leaves(
        {
            ("unifi_firewall_zone.iot", ("network_ids", 0)): oc,
            ("unifi_network.iot", ("firewall_zone_id",)): oc,
        }
    )

    broken = _break_cycles(edges, leaves)  # type: ignore[arg-type]

    assert [(item.owner, item.target, item.attribute_paths) for item in broken] == [
        ("unifi_network.iot", "unifi_firewall_zone.iot", (("firewall_zone_id",),))
    ]


def test_cycle_keeps_the_strongest_schema_claim_then_breaks_by_address() -> None:
    """Catches a cycle break that depends on edge order or ignores required attributes."""
    required = {"required": True}
    optional = {"optional": True}
    computed = {"optional": True, "computed": True}
    a, b, c = "unifi_x.a", "unifi_x.b", "unifi_x.c"
    edges = {
        (a, b): (("ref",),),
        (b, c): (("ref",),),
        (c, a): (("ref",), ("other",)),
    }

    def broken(flags: dict[str, dict[str, object]]) -> list[tuple[str, str]]:
        leaves = _leaves(
            {(owner, ("ref",)): flags[owner] for owner in (a, b, c)}
            | {(c, ("other",)): flags["c-other"]}
        )
        return [
            (item.owner, item.target)
            for item in _break_cycles(edges, leaves)  # type: ignore[arg-type]
        ]

    everything = {a: required, b: optional, c: computed, "c-other": computed}
    assert broken(everything) == [(c, a)]
    # A second path on the same edge carries that edge's strongest claim.
    assert broken({**everything, "c-other": required}) == [(b, c)]
    tied = {a: optional, b: optional, c: optional, "c-other": optional}
    assert broken(tied) == [(a, b)]
    assert broken({**tied, a: computed}) == [(a, b)]
    assert broken({**tied, b: computed}) == [(b, c)]


def test_independent_cycles_each_lose_exactly_one_edge() -> None:
    """Catches over-breaking: an acyclic edge, or both edges of a two-cycle."""
    optional = {"optional": True}
    edges = {
        ("unifi_x.a", "unifi_x.b"): (("ref",),),
        ("unifi_x.b", "unifi_x.a"): (("ref",),),
        ("unifi_x.c", "unifi_x.d"): (("ref",),),
        ("unifi_x.d", "unifi_x.c"): (("ref",),),
        ("unifi_x.d", "unifi_x.e"): (("ref",),),
    }
    leaves = _leaves({(owner, ("ref",)): optional for owner, _ in edges})

    broken = _break_cycles(edges, leaves)  # type: ignore[arg-type]

    assert [(item.owner, item.target) for item in broken] == [
        ("unifi_x.a", "unifi_x.b"),
        ("unifi_x.c", "unifi_x.d"),
    ]
    assert _break_cycles({("unifi_x.a", "unifi_x.b"): (("ref",),)}, leaves) == ()  # type: ignore[arg-type]
    # The search from b must not loop on the c-d cycle it never leaves.
    into = {
        ("unifi_x.x", "unifi_x.b"): (("ref",),),
        ("unifi_x.b", "unifi_x.c"): (("ref",),),
        ("unifi_x.c", "unifi_x.d"): (("ref",),),
        ("unifi_x.d", "unifi_x.c"): (("ref",),),
    }
    assert [
        (item.owner, item.target)
        for item in _break_cycles(into, _leaves({(o, ("ref",)): optional for o, _ in into}))  # type: ignore[arg-type]
    ] == [("unifi_x.c", "unifi_x.d")]


# An object named "Data" gets the slug "data", which must not read as a data source.
@pytest.mark.parametrize("name", ["iot", "data"])
def test_self_reference_stays_literal(tmp_path: Path, name: str) -> None:
    """Catches a resource referencing its own id, which OpenTofu rejects as a cycle."""
    zone = _HEX["zone_iot"]
    (tmp_path / "generated.tf").write_bytes(
        f'# ubitofu: generated\nresource "unifi_firewall_zone" "{name}" {{\n'.encode()
        + b'  name        = "IoT"\n'
        + f'  network_ids = ["{zone}"]\n'.encode()
        + b"}\n"
    )
    module = index_effective_module(workdir=tmp_path)
    address = f"unifi_firewall_zone.{name}"
    targets = reference_targets(
        managed=[ManagedObject(address, "unifi_firewall_zone", zone, zone)],
        objects=[],
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=module,
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({address}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert plan.candidates == ()
    assert [(item.reason, item.attribute_path) for item in plan.findings] == [
        ("reference_cycle", ("network_ids", 0))
    ]


def test_mapped_id_in_an_ineligible_attribute_is_reported(tmp_path: Path) -> None:
    """Catches replacing a matching string the schema says is not a plain string."""
    zone = _HEX["zone_iot"]
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_network" "lan" {\n'
        + f'  name             = "LAN"\n  firewall_zone_id = "{zone}"\n'.encode()
        + f'  unknown_field    = "{zone}"\n'.encode()
        + b"}\n"
    )
    module = index_effective_module(workdir=tmp_path)
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), zone, "Internal")),
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=module,
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_network.lan"}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert dict(plan.candidates)[PurePosixPath("generated.tf")] == (
        b'# ubitofu: generated\nresource "unifi_network" "lan" {\n'
        b'  name             = "LAN"\n'
        b"  firewall_zone_id = data.unifi_firewall_zone.internal.id\n"
        + f'  unknown_field    = "{zone}"\n'.encode()
        + b"}\n\n"
        b'data "unifi_firewall_zone" "internal" {\n'
        b'  name = "Internal"\n'
        b'  site = "default"\n'
        b"}\n"
    )
    assert [(item.reason, item.attribute_path) for item in plan.findings] == [
        ("ineligible_attribute", ("unknown_field",))
    ]
    assert [item.address for item in plan.lookups] == ["data.unifi_firewall_zone.internal"]


def test_reference_plan_carries_the_rewrite_plan_and_the_broken_edges(tmp_path: Path) -> None:
    """Catches a caller losing which edge of a cycle stayed literal, or the plan behind it."""
    zone, network = _HEX["zone_iot"], _HEX["net_iot"]
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_network" "iot" {\n'
        + f'  name             = "IoT"\n  firewall_zone_id = "{zone}"\n}}\n\n'.encode()
        + b'resource "unifi_firewall_zone" "iot" {\n'
        + f'  name        = "IoT"\n  network_ids = ["{network}"]\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[
            ManagedObject("unifi_firewall_zone.iot", "unifi_firewall_zone", zone, zone),
            ManagedObject("unifi_network.iot", "unifi_network", network, network),
        ],
        objects=[],
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_firewall_zone.iot", "unifi_network.iot"}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert plan.broken == (
        BrokenEdge("unifi_network.iot", "unifi_firewall_zone.iot", (("firewall_zone_id",),)),
    )
    assert [
        (item.owner, item.attribute_path, item.replacement) for item in plan.plan.rewrites
    ] == [("unifi_firewall_zone.iot", ("network_ids", 0), "unifi_network.iot.id")]
    assert plan.candidates == plan.plan.candidates


def test_reference_to_a_resource_missing_from_the_module_is_rejected(tmp_path: Path) -> None:
    """Catches writing a reference OpenTofu cannot resolve."""
    network = _HEX["net_iot"]
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_firewall_zone" "iot" {\n'
        + f'  name        = "IoT"\n  network_ids = ["{network}"]\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[ManagedObject("unifi_network.gone", "unifi_network", network, network)],
        objects=[],
        schema=_SCHEMA,
    )

    with pytest.raises(
        ValueError, match=r"^reference target unifi_network\.gone is not in the module$"
    ):
        plan_references(
            module=index_effective_module(workdir=tmp_path),
            targets=targets,
            schema=_SCHEMA,
            owners=frozenset({"unifi_firewall_zone.iot"}),
            data_path=PurePosixPath("generated.tf"),
        )


def test_ids_outside_the_owners_neither_rewrite_nor_add_lookups(tmp_path: Path) -> None:
    """Catches an operator's literal pulling a data block, or a rewrite, into generation."""
    zone = _HEX["zone_internal"]
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_network" "lan" {\n  name = "LAN"\n}\n'
    )
    (tmp_path / "main.tf").write_bytes(
        f'resource "unifi_network" "operator" {{\n  firewall_zone_id = "{zone}"\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), zone, "Internal")),
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_network.lan"}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert plan.candidates == ()
    assert plan.lookups == ()
    assert plan.findings == ()


def test_owned_resource_without_a_served_schema_keeps_its_literals(tmp_path: Path) -> None:
    """Catches guessing which attributes of an unknown resource type can hold a reference."""
    zone = _HEX["zone_iot"]
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_unserved" "x" {\n'
        + f'  zone_id = "{zone}"\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[ManagedObject("unifi_firewall_zone.iot", "unifi_firewall_zone", zone, zone)],
        objects=[],
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_unserved.x"}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert plan.candidates == ()
    assert [(item.reason, item.owner, item.attribute_path) for item in plan.findings] == [
        ("ineligible_attribute", "unifi_unserved.x", ("zone_id",))
    ]


@pytest.mark.parametrize("tail", [b"# keep X\n", b"# keep \t\n\n\n"])
def test_data_blocks_append_after_the_destination_bytes(tmp_path: Path, tail: bytes) -> None:
    """Catches trimming anything but the destination's final newlines before a data block."""
    zone = _HEX["zone_internal"]
    head = (
        b'# ubitofu: generated\nresource "unifi_network" "lan" {\n'
        + f'  firewall_zone_id = "{zone}"\n}}\n'.encode()
    )
    (tmp_path / "generated.tf").write_bytes(head + tail)
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), zone, "Internal")),
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_network.lan"}),
        data_path=PurePosixPath("generated.tf"),
    )

    rewritten = head.replace(f'"{zone}"'.encode(), b"data.unifi_firewall_zone.internal.id")
    assert dict(plan.candidates)[PurePosixPath("generated.tf")] == (
        rewritten
        + tail.rstrip(b"\n")
        + b'\n\ndata "unifi_firewall_zone" "internal" {\n'
        b'  name = "Internal"\n'
        b'  site = "default"\n'
        b"}\n"
    )


def test_unused_lookups_add_no_data_blocks(tmp_path: Path) -> None:
    """Catches emitting a data block for every built-in object, referenced or not."""
    (tmp_path / "generated.tf").write_bytes(
        b'# ubitofu: generated\nresource "unifi_network" "lan" {\n  name = "LAN"\n}\n'
    )
    module = index_effective_module(workdir=tmp_path)
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), _HEX["zone_internal"], "Internal")),
        schema=_SCHEMA,
    )

    plan = plan_references(
        module=module,
        targets=targets,
        schema=_SCHEMA,
        owners=frozenset({"unifi_network.lan"}),
        data_path=PurePosixPath("generated.tf"),
    )

    assert plan.candidates == ()
    assert plan.lookups == ()


@pytest.mark.skipif(
    not os.environ.get("UBITOFU_TEST_PROVIDER_PLUGIN_DIR") or shutil.which("tofu") is None,
    reason="needs tofu and a local provider plugin directory",
)
@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_generated_references_resolve_without_cycles_in_tofu_validate(
    tmp_path: Path, ids: dict[str, str]
) -> None:
    """Catches a reference to a missing block or a dependency cycle OpenTofu rejects.

    Offline by construction: UBITOFU_TEST_PROVIDER_PLUGIN_DIR points at a
    filesystem mirror holding the jamesbraid/unifi provider, and init never
    reaches a registry.
    """
    preview = render_generate(_snapshot(ids))
    prepare_transaction(workdir=tmp_path, files=preview.candidates).commit()
    (tmp_path / "providers.tf").write_text(
        "terraform {\n  required_providers {\n    unifi = {\n"
        '      source = "registry.terraform.io/jamesbraid/unifi"\n    }\n  }\n}\n'
    )
    plugins = os.environ["UBITOFU_TEST_PROVIDER_PLUGIN_DIR"]
    init = subprocess.run(
        ["tofu", "init", "-backend=false", "-input=false", f"-plugin-dir={plugins}"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert init.returncode == 0, init.stdout + init.stderr
    validated = subprocess.run(
        ["tofu", "validate", "-no-color"], cwd=tmp_path, capture_output=True, text=True
    )
    assert validated.returncode == 0, validated.stdout + validated.stderr


# Reconcile appends resources the controller grew since the last run. Only the
# appended blocks may gain references; what the module already holds is left
# for the operator's own migration.


def _reconcile_zones(ids: dict[str, str]) -> list[ControllerObject]:
    return _objects(
        (_ZONES, ("unifi_firewall_zone",), ids["zone_iot"], "IoT"),
        (_ZONES, ("unifi_firewall_zone",), ids["zone_internal"], "Internal"),
        (_ZONES, ("unifi_firewall_zone",), ids["zone_external"], "External"),
    )


def _reconcile_module(ids: dict[str, str]) -> dict[str, bytes]:
    """An existing module that manages only the IoT zone, and one operator literal."""
    return {
        "generated.tf": (
            b'# ubitofu: generated\nresource "unifi_firewall_zone" "iot" {\n'
            b'  name = "IoT"\n}\n'
        ),
        "imports.tf": (
            b"# ubitofu: generated\nimport {\n  to = unifi_firewall_zone.iot\n"
            + f'  id = "{ids["zone_iot"]}"\n}}\n'.encode()
        ),
        "main.tf": (
            b'resource "unifi_network" "operator" {\n  name             = "Operator"\n'
            + f'  firewall_zone_id = "{ids["zone_iot"]}"\n}}\n'.encode()
        ),
    }


def _policy(ids: dict[str, str], *, destination: str = "zone_external") -> dict[str, object]:
    return {
        "name": "IoT to LAN",
        "action": "ALLOW",
        "source": {"matching_target": "NETWORK", "zone_id": ids["zone_iot"]},
        "destination": {"matching_target": "NETWORK", "zone_id": ids[destination]},
    }


def _render_reconcile(
    tmp_path: Path,
    files: dict[str, bytes],
    *,
    state: dict[str, dict[str, object]],
    appends: dict[str, tuple[dict[str, object], str]],
    objects: list[ControllerObject],
) -> ReconcilePreview:
    for name, source in files.items():
        (tmp_path / name).write_bytes(source)
    identities = tuple(
        FileIdentity(
            PurePosixPath(name), 1, 2, 0o100644, 3, 4, len(source), 5,
            hashlib.sha256(source).hexdigest(),
        )
        for name, source in sorted(files.items())
    )
    observations = tuple(
        ResourceObservation(
            address=parse_opentofu_address(address),
            committed=SourceResource(
                parse_opentofu_address(address), identities[0], b"", _object(values)
            ),
            base=None,
            desired=None,
            live=None,
            change=None,
            lifecycle=LifecyclePolicy(False, "attention"),
            collection_identities=(),
        )
        for address, values in sorted(state.items())
    )
    plan = ReconcilePlan(
        tuple(
            ResourceDecision(
                parse_opentofu_address(address),
                Disposition.APPEND,
                ReasonCode.LIVE_RESOURCE_NEW,
                (
                    AppendResource(parse_opentofu_address(address), _object(values)),
                    AppendImport(parse_opentofu_address(address), import_id),
                ),
                (),
            )
            for address, (values, import_id) in sorted(appends.items())
        )
    )
    snapshot = ReconcileSnapshot(
        observations,
        index_effective_module(workdir=tmp_path),
        identities,
        "c" * 64,
        _SCHEMA,
        tuple(objects),
    )
    preview = render_reconcile(snapshot=snapshot, plan=plan)
    assert preview.valid
    return preview


def _appended(preview: ReconcilePreview) -> str:
    candidates = {item.relative_path: item.candidate for item in preview.files}
    rendered = candidates[PurePosixPath("reconciled_new.tf")]
    assert rendered is not None
    return rendered.decode()


def _found(preview: ReconcilePreview) -> list[tuple[str, str | None, object]]:
    return [
        (item.reason_code, item.address, item.attribute_paths) for item in preview.findings
    ]


@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_appended_resource_references_a_managed_object_and_a_builtin_lookup(
    tmp_path: Path, ids: dict[str, str]
) -> None:
    """Catches reconcile appending a literal id the module could hold as a reference."""
    preview = _render_reconcile(
        tmp_path,
        _reconcile_module(ids),
        state={"unifi_firewall_zone.iot": {"id": ids["zone_iot"], "name": "IoT"}},
        appends={"unifi_firewall_policy.iot_to_lan": (_policy(ids), ids["policy"])},
        objects=_reconcile_zones(ids),
    )

    # The operator's literal in main.tf stays: committed HCL is not reconcile's to migrate.
    assert preview.changed_paths == (PurePosixPath("reconciled_new.tf"),)
    assert _appended(preview) == (
        "# ubitofu: reconcile-preview v1\n\n"
        'resource "unifi_firewall_policy" "iot_to_lan" {\n'
        '  action      = "ALLOW"\n'
        "  destination = {\n"
        '    matching_target = "NETWORK",\n'
        "    zone_id         = data.unifi_firewall_zone.external.id,\n"
        "  }\n"
        '  name        = "IoT to LAN"\n'
        "  source      = {\n"
        '    matching_target = "NETWORK",\n'
        "    zone_id         = unifi_firewall_zone.iot.id,\n"
        "  }\n"
        "}\n"
        "import {\n"
        "  to = unifi_firewall_policy.iot_to_lan\n"
        f'  id = "{ids["policy"]}"\n'
        "}\n\n"
        'data "unifi_firewall_zone" "external" {\n'
        '  name = "External"\n'
        '  site = "default"\n'
        "}\n"
    )
    assert preview.findings == ()


def test_resource_without_a_state_id_is_never_an_appended_reference_target(
    tmp_path: Path,
) -> None:
    """Catches trusting an import block whose object the provider has not reported."""
    preview = _render_reconcile(
        tmp_path,
        _reconcile_module(_HEX),
        state={"unifi_firewall_zone.iot": {"name": "IoT"}},
        appends={"unifi_firewall_policy.iot_to_lan": (_policy(_HEX), _HEX["policy"])},
        objects=_reconcile_zones(_HEX),
    )

    assert "zone_id         = data.unifi_firewall_zone.iot.id," in _appended(preview)
    assert "= unifi_firewall_zone.iot.id" not in _appended(preview)


_ZONE_LOOKUP = 'data "unifi_firewall_zone" "{label}" {{\n  name = "External"\n{rest}}}\n'
_SITE = '  site = "default"\n'


@pytest.mark.parametrize(
    ("existing", "label", "reused"),
    [
        # The same lookup is reused whatever order its arguments are in, and
        # other blocks before or after it, even nested ones, do not hide it.
        (
            {
                "a.tf.json": '{"locals": {"x": 1}}\n',
                "main.tf": 'resource "unifi_firewall_group" "x" {\n}\n'
                + _ZONE_LOOKUP.format(label="skipped", rest=_SITE + "  lifecycle {\n  }\n")
                + 'data "unifi_firewall_zone" "external" {\n'
                '  site = "default"\n  name = "External"\n}\n'
                'data "unifi_network" "external" {\n  name = "LAN"\n  lifecycle {\n  }\n}\n',
            },
            "external",
            True,
        ),
        # Two blocks find the same object: the first address wins, wherever it sits.
        (
            {
                "main.tf": _ZONE_LOOKUP.format(label="outside", rest=_SITE)
                + _ZONE_LOOKUP.format(label="edge", rest=_SITE)
            },
            "edge",
            True,
        ),
        (
            {
                "main.tf": _ZONE_LOOKUP.format(label="edge", rest=_SITE)
                + _ZONE_LOOKUP.format(label="outside", rest=_SITE)
            },
            "edge",
            True,
        ),
        # Anything that may change which object a block finds keeps it from
        # being reused, but its address is still taken.
        ({"main.tf": _ZONE_LOOKUP.format(label="external", rest="")}, "external_2", False),
        (
            {"main.tf": _ZONE_LOOKUP.format(label="external", rest="  site = var.site\n")},
            "external_2",
            False,
        ),
        (
            {"main.tf": _ZONE_LOOKUP.format(label="external", rest='  site = "def\\u0061ult"\n')},
            "external_2",
            False,
        ),
        (
            {"main.tf": _ZONE_LOOKUP.format(label="external", rest=_SITE + "  count = 1\n")},
            "external_2",
            False,
        ),
        (
            {
                "main.tf": _ZONE_LOOKUP.format(
                    label="external", rest=_SITE + "  lifecycle {\n  }\n"
                )
            },
            "external_2",
            False,
        ),
        (
            {
                "main.tf.json": '{"data": {"unifi_firewall_zone": {"external": '
                '{"name": "External", "site": "default"}}}}\n'
            },
            "external_2",
            False,
        ),
        # Only a top-level data block is a lookup: neither a resource nor a
        # block nested inside one is reused or takes a data address.
        (
            {
                "main.tf": 'resource "unifi_firewall_zone" "external" {\n'
                '  name = "External"\n' + _SITE + "}\n"
                'resource "unifi_firewall_group" "edge" {\n'
                + _ZONE_LOOKUP.format(label="edge", rest=_SITE)
                + "}\n"
            },
            "external",
            False,
        ),
        # Another data type's label does not take this one's address.
        (
            {"main.tf": 'data "unifi_network" "external" {\n  name = "LAN"\n}\n'},
            "external",
            False,
        ),
    ],
)
def test_appended_lookup_reuses_an_identical_data_block_and_never_duplicates_one(
    tmp_path: Path, existing: dict[str, str], label: str, reused: bool
) -> None:
    """Catches a second data block for one object, or two blocks at one address."""
    files = {**_reconcile_module(_HEX), **{k: v.encode() for k, v in existing.items()}}

    preview = _render_reconcile(
        tmp_path,
        files,
        state={"unifi_firewall_zone.iot": {"id": _HEX["zone_iot"], "name": "IoT"}},
        appends={"unifi_firewall_policy.iot_to_lan": (_policy(_HEX), _HEX["policy"])},
        objects=_reconcile_zones(_HEX),
    )

    appended = _appended(preview)
    assert f"zone_id         = data.unifi_firewall_zone.{label}.id," in appended
    assert ('data "unifi_firewall_zone"' in appended) is not reused
    if not reused:
        assert f'data "unifi_firewall_zone" "{label}" {{\n' in appended
    assert preview.findings == ()


def test_a_reused_lookup_does_not_stop_the_next_object_getting_one(tmp_path: Path) -> None:
    """Catches the first reused data block ending the search for every later object."""
    files = {
        **_reconcile_module(_HEX),
        "main.tf": b'data "unifi_firewall_zone" "inside" {\n  name = "Internal"\n'
        + _SITE.encode()
        + b"}\n",
    }
    source = {"matching_target": "NETWORK", "zone_id": _HEX["zone_internal"]}

    preview = _render_reconcile(
        tmp_path,
        files,
        state={},
        appends={
            "unifi_firewall_policy.iot_to_lan": (
                {**_policy(_HEX), "source": source},
                _HEX["policy"],
            )
        },
        objects=_reconcile_zones(_HEX),
    )

    appended = _appended(preview)
    assert "zone_id         = data.unifi_firewall_zone.inside.id," in appended
    assert "zone_id         = data.unifi_firewall_zone.external.id," in appended
    assert preview.findings == ()


@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_appended_resources_that_would_form_a_cycle_keep_one_literal(
    tmp_path: Path, ids: dict[str, str]
) -> None:
    """Catches appending a network and its zone that reference each other."""
    preview = _render_reconcile(
        tmp_path,
        {"main.tf": b'terraform {}\n'},
        state={},
        appends={
            "unifi_network.iot": (
                {"name": "IoT", "purpose": "corporate", "firewall_zone_id": ids["zone_iot"]},
                ids["net_iot"],
            ),
            "unifi_firewall_zone.iot": (
                {"name": "IoT", "network_ids": [ids["net_iot"]]},
                ids["zone_iot"],
            ),
        },
        objects=_reconcile_zones(ids),
    )

    # The network's zone is the backlink, so it is the edge that stays literal.
    assert _appended(preview) == (
        "# ubitofu: reconcile-preview v1\n\n"
        'resource "unifi_firewall_zone" "iot" {\n'
        '  name        = "IoT"\n'
        "  network_ids = [\n"
        "    unifi_network.iot.id,\n"
        "  ]\n"
        "}\n"
        "import {\n"
        "  to = unifi_firewall_zone.iot\n"
        f'  id = "{ids["zone_iot"]}"\n'
        "}\n"
        'resource "unifi_network" "iot" {\n'
        f'  firewall_zone_id = "{ids["zone_iot"]}"\n'
        '  name             = "IoT"\n'
        '  purpose          = "corporate"\n'
        "}\n"
        "import {\n"
        "  to = unifi_network.iot\n"
        f'  id = "{ids["net_iot"]}"\n'
        "}\n"
    )
    assert _found(preview) == [
        ("reference_cycle_broken", "unifi_network.iot", (("firewall_zone_id",),))
    ]


@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_appended_unmapped_id_stays_literal_and_reaches_the_receipt(
    tmp_path: Path, ids: dict[str, str]
) -> None:
    """Catches a literal id reconcile keeps without the receipt saying where."""
    preview = _render_reconcile(
        tmp_path,
        _reconcile_module(ids),
        state={"unifi_firewall_zone.iot": {"id": ids["zone_iot"], "name": "IoT"}},
        appends={
            "unifi_firewall_policy.iot_to_lan": (
                _policy(ids, destination="stale"),
                ids["policy"],
            )
        },
        objects=_reconcile_zones(ids),
    )

    assert f'zone_id         = "{ids["stale"]}",' in _appended(preview)
    receipt = json.loads(render_json(reconcile_outcome(preview)))
    assert [
        (item["reason_code"], item["severity"], item.get("address"), item["attribute_paths"])
        for item in receipt["outcome"]["items"]
        if item["reason_code"] != "live_resource_new"
    ] == [
        (
            "unmapped_object_id",
            "warning",
            "unifi_firewall_policy.iot_to_lan",
            [["destination", "zone_id"]],
        )
    ]
    assert receipt["outcome"]["blocked"] is False


def test_appended_import_ids_stay_literal_and_unreported(tmp_path: Path) -> None:
    """Catches reporting the composite import id reconcile must write as it is."""
    network, peer = _HEX["net_wg"], _HEX["peer"]

    # Another file's import block spans the same offsets as the appended
    # resource, and must not hide its finding.
    padded = b"import {\n  to = unifi_firewall_group.padding\n  id = \"padding\"\n" + (
        b"  # padding\n" * 40
    ) + b"}\n"
    preview = _render_reconcile(
        tmp_path,
        {"main.tf": b'terraform {}\n', "a.tf": padded},
        state={},
        appends={
            "unifi_wireguard_peer.laptop": (
                {"name": "laptop", "network_id": network, "interface_ip": "192.0.2.2"},
                f"{network}:{peer}",
            )
        },
        objects=[],
    )

    assert f'id = "{network}:{peer}"' in _appended(preview)
    assert _found(preview) == [
        ("unmapped_object_id", "unifi_wireguard_peer.laptop", (("network_id",),))
    ]


@pytest.mark.skipif(
    not os.environ.get("UBITOFU_TEST_PROVIDER_PLUGIN_DIR") or shutil.which("tofu") is None,
    reason="needs tofu and a local provider plugin directory",
)
@pytest.mark.parametrize("ids", [_HEX, _UUID], ids=["hex", "uuid"])
def test_appended_references_resolve_without_cycles_in_tofu_validate(
    tmp_path: Path, ids: dict[str, str]
) -> None:
    """Catches an appended reference OpenTofu cannot resolve, or a cycle it rejects.

    Offline by construction, like the generated module's validate test.
    """
    files = {
        **_reconcile_module(ids),
        "providers.tf": (
            b"terraform {\n  required_providers {\n    unifi = {\n"
            b'      source = "registry.terraform.io/jamesbraid/unifi"\n    }\n  }\n}\n'
        ),
    }
    # A new guest network and its zone point at each other; the policy points
    # at a managed zone and a built-in one.
    guest_zone = ids["zone_internal"]
    preview = _render_reconcile(
        tmp_path,
        files,
        state={"unifi_firewall_zone.iot": {"id": ids["zone_iot"], "name": "IoT"}},
        appends={
            "unifi_firewall_policy.iot_to_lan": (_policy(ids), ids["policy"]),
            "unifi_network.guest": (
                {"name": "Guest", "purpose": "guest", "firewall_zone_id": guest_zone},
                ids["net_guest_a"],
            ),
            "unifi_firewall_zone.guest": (
                {"name": "Guest", "network_ids": [ids["net_guest_a"]]},
                guest_zone,
            ),
        },
        objects=_reconcile_zones(ids),
    )
    assert [item.reason_code for item in preview.findings] == ["reference_cycle_broken"]
    for item in preview.files:
        assert item.candidate is not None
        (tmp_path / item.relative_path).write_bytes(item.candidate)
    plugins = os.environ["UBITOFU_TEST_PROVIDER_PLUGIN_DIR"]
    init = subprocess.run(
        ["tofu", "init", "-backend=false", "-input=false", f"-plugin-dir={plugins}"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert init.returncode == 0, init.stdout + init.stderr
    validated = subprocess.run(
        ["tofu", "validate", "-no-color"], cwd=tmp_path, capture_output=True, text=True
    )
    assert validated.returncode == 0, validated.stdout + validated.stderr
def test_without_owners_every_block_is_rewritten(tmp_path: Path) -> None:
    """Catches the id migration, which owns the whole module, skipping operator blocks."""
    zone = _HEX["zone_internal"]
    (tmp_path / "main.tf").write_bytes(
        f'resource "unifi_network" "operator" {{\n  firewall_zone_id = "{zone}"\n}}\n\n'
        'resource "unifi_firewall_zone" "internal" {\n  name = "Internal"\n}\n'.encode()
    )

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=reference_targets(
            managed=[
                ManagedObject("unifi_firewall_zone.internal", "unifi_firewall_zone", zone, zone)
            ],
            objects=[],
            schema=_SCHEMA,
        ),
        schema=_SCHEMA,
        owners=None,
        data_path=None,
    )

    assert plan.candidates == (
        (
            PurePosixPath("main.tf"),
            b'resource "unifi_network" "operator" {\n'
            b"  firewall_zone_id = unifi_firewall_zone.internal.id\n}\n\n"
            b'resource "unifi_firewall_zone" "internal" {\n  name = "Internal"\n}\n',
        ),
    )


def test_a_reference_the_module_already_holds_closes_a_cycle(tmp_path: Path) -> None:
    """Catches rekey turning a cycle-breaking literal back into a reference.

    Generate kept the network's zone id literal because the zone already names
    the network. Re-keying that module saw only its own new edge, rewrote the
    literal into a reference, and OpenTofu rejected the module as a cycle.
    """
    zone = _HEX["zone_iot"]
    source = (
        f'resource "unifi_network" "iot" {{\n  firewall_zone_id = "{zone}"\n}}\n\n'
        'resource "unifi_firewall_zone" "iot" {\n'
        "  network_ids = [unifi_network.iot.id]\n}\n"
    ).encode()
    (tmp_path / "main.tf").write_bytes(source)

    plan = plan_references(
        module=index_effective_module(workdir=tmp_path),
        targets=reference_targets(
            managed=[ManagedObject("unifi_firewall_zone.iot", "unifi_firewall_zone", zone, zone)],
            objects=[],
            schema=_SCHEMA,
        ),
        schema=_SCHEMA,
        owners=None,
        data_path=None,
    )

    assert plan.candidates == ()
    assert plan.broken == (
        BrokenEdge("unifi_network.iot", "unifi_firewall_zone.iot", (("firewall_zone_id",),)),
    )
    assert [(item.owner, item.reason) for item in plan.findings] == [
        ("unifi_network.iot", "reference_cycle")
    ]


def test_existing_edges_belong_to_the_block_that_holds_the_reference(tmp_path: Path) -> None:
    """Catches an edge credited to the wrong block, or a JSON or import reference
    stopping or polluting the scan."""
    (tmp_path / "a.tf.json").write_text(json.dumps({"resource": {"unifi_port_profile": {
        "json": {"native_networkconf_id": "${unifi_network.iot.id}"}}}}))
    (tmp_path / "main.tf").write_text(
        'resource "unifi_network" "iot" {\n  name = "IoT"\n}\n\n'
        'resource "unifi_firewall_zone" "iot" {\n'
        "  network_ids = [unifi_network.iot.id]\n}\n\n"
        'import {\n  to = unifi_firewall_zone.iot\n  id = "zone"\n}\n'
    )
    module = index_effective_module(workdir=tmp_path)
    assert module.references[0].expression is None  # the JSON reference comes first

    assert _existing_edges(module) == {("unifi_firewall_zone.iot", "unifi_network.iot")}


def test_an_existing_reference_is_never_the_edge_that_breaks() -> None:
    """Catches breaking a reference the module already holds instead of a new one."""
    required = {"required": True}
    computed = {"optional": True, "computed": True}
    new = {("unifi_x.a", "unifi_x.b"): (("ref",),)}

    broken = _break_cycles(
        new,
        _leaves({("unifi_x.a", ("ref",)): required, ("unifi_x.b", ("ref",)): computed}),  # type: ignore[arg-type]
        fixed=frozenset({("unifi_x.b", "unifi_x.a")}),
    )

    assert [(item.owner, item.target) for item in broken] == [("unifi_x.a", "unifi_x.b")]
    # With no new edge in the loop, a cycle the module already has is not ours.
    assert _break_cycles({}, _leaves({}), fixed=frozenset({("a", "b"), ("b", "a")})) == ()  # type: ignore[arg-type]


def test_a_lookup_without_a_data_destination_is_rejected(tmp_path: Path) -> None:
    """Catches a data block being needed when the caller said there is nowhere to put it."""
    zone = _HEX["zone_internal"]
    (tmp_path / "main.tf").write_bytes(
        f'resource "unifi_network" "operator" {{\n  firewall_zone_id = "{zone}"\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), zone, "Internal")),
        schema=_SCHEMA,
    )

    with pytest.raises(ValueError, match="^data block destination is not part of the module$"):
        plan_references(
            module=index_effective_module(workdir=tmp_path),
            targets=targets,
            schema=_SCHEMA,
            owners=None,
            data_path=None,
        )


def test_a_lookup_whose_data_destination_is_missing_is_rejected(tmp_path: Path) -> None:
    """Catches appending data blocks to a file the module does not have."""
    zone = _HEX["zone_internal"]
    (tmp_path / "main.tf").write_bytes(
        f'resource "unifi_network" "operator" {{\n  firewall_zone_id = "{zone}"\n}}\n'.encode()
    )
    targets = reference_targets(
        managed=[],
        objects=_objects((_ZONES, ("unifi_firewall_zone",), zone, "Internal")),
        schema=_SCHEMA,
    )

    with pytest.raises(ValueError, match="^data block destination is not part of the module$"):
        plan_references(
            module=index_effective_module(workdir=tmp_path),
            targets=targets,
            schema=_SCHEMA,
            owners=None,
            data_path=PurePosixPath("generated.tf"),
        )
