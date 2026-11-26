# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
from collections.abc import Iterable
from dataclasses import dataclass, field

from .controller import Controller
from .manifest import MANIFEST, ResourceSpec
from .reconcile_model import ControllerRecord
from .values import FrozenObject, FrozenValue, freeze_value


@dataclass(frozen=True)
class ImportTarget:
    resource_type: str
    name_hint: str
    import_id: str


@dataclass(frozen=True)
class EnumerationExclusion:
    """A bounded, counted controller object class deliberately outside IaC.

    ``reason`` is one of the keys documented at ``_skip_reason`` plus
    ``unadopted_device``. An exclusion is a deliberate decision, not missing
    coverage: generation reports it and carries on.
    """

    resource_type: str
    reason: str
    count: int

    def __post_init__(self) -> None:
        if self.count < 1:
            raise ValueError("enumeration exclusion count must be positive")


@dataclass(frozen=True)
class ControllerObject:
    """One object of an object-id keyed endpoint, whether it is imported or not.

    Generated HCL points at other objects by reference. An imported object is
    referenced through its resource; one that is not, such as a built-in
    firewall zone, can still be found by a provider data source, which needs
    its name and the manifest types its endpoint backs.
    """

    endpoint: str
    resource_types: tuple[str, ...]
    object_id: str
    name: str | None
    site: str


@dataclass
class EnumerationResult:
    targets: list[ImportTarget] = field(default_factory=list)
    accepted_exclusions: list[EnumerationExclusion] = field(default_factory=list)
    records: list[ControllerRecord] = field(default_factory=list)
    covered_resource_types: list[str] = field(default_factory=list)
    objects: list[ControllerObject] = field(default_factory=list)


_ALIAS_SKIP = {"unifi_account"}  # rest/account alias — unifi_radius_user wins


def _is_app_policy(obj: dict[str, object]) -> bool:
    """A firewall policy is app-based when source/destination match on APP.

    The provider's matching_target validator accepts ANY/NETWORK/CLIENT/IP/
    DEVICE/MAC/WEB but not APP (DPI / app_ids), so such policies cannot be
    represented and must be skipped.
    """
    for side in ("source", "destination"):
        sub = obj.get(side)
        if isinstance(sub, dict) and str(sub.get("matching_target")).upper() == "APP":
            return True
    return False


def _skip_reason(spec: ResourceSpec, obj: dict[str, object]) -> str | None:
    """Name the deliberate reason an object is left out of IaC, or None.

    Reasons: ``app_policy`` (a firewall policy matching on APP, which the
    provider cannot represent), ``radius_default`` (the built-in profile whose
    required secret cannot be sourced), ``usergroup_default`` (the built-in
    QoS group with -1 sentinel rates the provider rejects),
    ``power_supervisor`` (controller-managed, adoption deliberately parked) and
    ``apgroup_default`` (the built-in "All APs" group with implicit members).
    """
    rt = spec.resource_type
    # Power supervisors are enumerated (so the count stays visible) but never
    # adopted — a deliberate scope decision, not a provider limitation: the
    # provider models the type fine. Skipping whole-type also keeps the v2 record
    # away from extract_id, which is what used to abort the run: these records are
    # keyed by `id` and carry the device MAC as `client_mac`, with no `mac` key at
    # all. To un-park, delete this branch — the spec's `_id` rule already derives
    # identity correctly on both the controller and tofu-state sides — but teach
    # _name_hint about `id`/`client_mac` first, or every supervisor slugs off the
    # site name and assign_slugs hands out site/site_2/... in controller list
    # order (an unstable slug->identity map).
    if rt == "unifi_power_supervisor":
        return "power_supervisor"
    if rt == "unifi_firewall_policy" and _is_app_policy(obj):
        return "app_policy"
    # attr_no_delete marks a built-in/default object (like firewall `predefined`).
    # The lone default radius profile / QoS usergroup carry unsourceable secrets
    # or -1 sentinel rates the provider rejects — skip rather than emit invalid.
    if rt == "unifi_radius_profile" and obj.get("attr_no_delete"):
        return "radius_default"
    if rt == "unifi_client_qos_rate" and obj.get("attr_no_delete"):
        return "usergroup_default"
    # The built-in "All APs" group (attr_no_delete, attr_hidden_id="default")
    # is controller-managed with an implicit "all members" device_macs — not
    # importable as a unifi_ap_group; only custom groups are.
    if rt == "unifi_ap_group" and obj.get("attr_no_delete"):
        return "apgroup_default"
    return None


def matches(obj: dict[str, object], spec: ResourceSpec) -> bool:
    if spec.discriminator:
        for key, allowed in _policy_items(spec.discriminator):
            assert isinstance(allowed, str)
            if str(obj.get(key)) not in allowed.split("|"):
                return False
    if spec.include:
        for key, want in _policy_items(spec.include):
            if want == "__present__":
                if not obj.get(key):
                    return False
            elif obj.get(key) != _external_value(want):
                return False
    return True


def _policy_items(value: FrozenObject | object) -> tuple[tuple[str, FrozenValue], ...]:
    if not isinstance(value, FrozenObject):
        raise ValueError("manifest policy was not frozen")
    return value.items


def _external_value(value: FrozenValue) -> object:
    if isinstance(value, FrozenObject):
        return {key: _external_value(item) for key, item in value.items}
    if isinstance(value, tuple):
        return [_external_value(item) for item in value]
    return value


def derive_identity(id_rule: str, record: dict[str, object], site: str) -> str | None:
    """Single source of truth for resource identity derivation.

    Tolerates both controller objects (object id in ``_id``) and tofu state
    rows (object id in ``id``), using ``record.get("_id") or record.get("id")``
    for rules that need the object id.

    An unknown ``id_rule`` raises ``ValueError`` immediately so a developer
    adding a new rule without updating this function gets a loud failure rather
    than a silent wrong identity.

    id_rules handled:
    - ``_id``         — bare object id (most resources)
    - ``mac``         — MAC address (unifi_client, unifi_power_supervisor)
    - ``mac_or_id``   — MAC if present, otherwise object id (unifi_device)
    - ``site``        — site name singleton; identity is the site itself
    - ``site:_id``    — composite "<site>:<object_id>" (unused in manifest;
                        kept correct so it can't bite when first used)
    - ``wg_two_level``— composite "<network_id>:<peer_id>" for wireguard_peer;
                        controller records must be augmented with network_id
                        by the caller (_enumerate_wireguard injects it)
    """
    if id_rule == "_id":
        oid = record.get("_id") or record.get("id")
        return str(oid) if oid is not None else None
    if id_rule == "mac":
        mac = record.get("mac")
        return str(mac) if mac is not None else None
    if id_rule == "mac_or_id":
        mac = record.get("mac")
        if mac:
            return str(mac)
        oid = record.get("_id") or record.get("id")
        return str(oid) if oid is not None else None
    if id_rule == "site":
        # Singletons: the enumerator emits the site name as the import_id;
        # the provider stores id = site_name in state. Both sides call this
        # function with the actual site string — no record field needed.
        return site
    if id_rule == "site:_id":
        oid = record.get("_id") or record.get("id")
        return f"{site}:{oid}" if oid is not None else None
    if id_rule == "wg_two_level":
        # Enumerator augments each peer record with network_id before calling
        # here; state rows carry network_id natively.
        nid = record.get("network_id")
        pid = record.get("_id") or record.get("id")
        return f"{nid}:{pid}" if nid is not None and pid is not None else None
    raise ValueError(f"unknown id_rule: {id_rule!r}")


def extract_id(obj: dict[str, object], spec: ResourceSpec, site: str) -> str:
    """Derive the import_id for a live controller object.

    Delegates to derive_identity so both the controller side and the tofu-state
    side use identical logic — drift between the two is structurally impossible.
    """
    result = derive_identity(spec.id_rule, obj, site)
    if result is None:
        raise ValueError(
            f"cannot derive identity for {spec.resource_type} "
            f"(id_rule={spec.id_rule!r}) from {obj!r}"
        )
    return result


def _name_hint(obj: dict[str, object], spec: ResourceSpec, site: str) -> str:
    if spec.id_rule == "site":
        return spec.resource_type.removeprefix("unifi_")
    # `key`/`host_name` cover records that leave `name` null: unifi_dns_record
    # (static-dns keys the hostname under `key`) and unifi_dynamic_dns
    # (host_name) — so `to =` labels read as the hostname, not n_<hex>.
    return str(obj.get("name") or obj.get("hostname") or obj.get("host_name")
               or obj.get("key") or obj.get("_id") or site)


def enumerate_controller(
    ctl: Controller,
    manifest: Iterable[ResourceSpec] = MANIFEST,
    *,
    capture_records: bool = False,
) -> EnumerationResult:
    result = EnumerationResult()
    specs = list(manifest)
    skipped: dict[tuple[str, str], int] = {}
    unadopted_devices = 0
    for spec in specs:
        if spec.resource_type in _ALIAS_SKIP:
            continue
        if spec.id_rule == "site":  # singleton — import by site, not enumerated
            singleton = (
                ctl.collection(spec.endpoint)
                if capture_records or spec.skip_if_empty
                else []
            )
            if capture_records:
                result.covered_resource_types.append(spec.resource_type)
            if spec.skip_if_empty and not singleton:
                # Not configured on the controller: nothing to import and
                # nothing lost, so nothing to report either.
                continue
            hint = _name_hint({}, spec, ctl.site)  # pragma: no mutate — equivalent: id_rule=="site" branch of _name_hint ignores its obj ({}) and site args (returns resource_type.removeprefix); the spec arg is exercised by test_singleton_setting_imports_by_site  # noqa: E501
            result.targets.append(ImportTarget(spec.resource_type, hint, ctl.site))
            raw: dict[str, object]
            if len(singleton) == 1:
                raw = {**singleton[0], "site": ctl.site}
            else:
                raw = {"site": ctl.site, "sections": singleton}
            if capture_records:
                result.records.append(_controller_record(spec.resource_type, ctl.site, raw))
            continue
        if spec.id_rule == "wg_two_level":
            if capture_records:
                result.covered_resource_types.append(spec.resource_type)
            records = result.records if capture_records else None
            result.targets.extend(_enumerate_wireguard(ctl, spec, records))
            continue
        collection = ctl.collection(spec.endpoint)
        if capture_records:
            result.covered_resource_types.append(spec.resource_type)
            if spec.id_rule in {"_id", "site:_id"}:
                _capture_objects(result.objects, specs, spec.endpoint, collection, ctl.site)
        for obj in collection:
            if not matches(obj, spec):
                continue
            # stat/device also returns discovered hardware awaiting adoption.
            # It stays visible as an accepted exclusion, but is neither an HCL
            # target nor evidence that generation coverage is incomplete.
            if spec.resource_type == "unifi_device" and obj.get("adopted") is False:
                unadopted_devices += 1
                continue
            reason = _skip_reason(spec, obj)
            if reason is not None:
                skipped_key = (spec.resource_type, reason)
                skipped[skipped_key] = skipped.get(skipped_key, 0) + 1
                continue
            import_id = extract_id(obj, spec, ctl.site)
            result.targets.append(ImportTarget(
                spec.resource_type,
                _name_hint(obj, spec, ctl.site),
                import_id))
            if capture_records:
                result.records.append(_controller_record(spec.resource_type, import_id, obj))
    for (resource_type, reason), count in sorted(skipped.items()):
        result.accepted_exclusions.append(
            EnumerationExclusion(resource_type, reason, count)
        )
    if unadopted_devices:
        result.accepted_exclusions.append(
            EnumerationExclusion(
                "unifi_device", "unadopted_device", unadopted_devices
            )
        )
    return result


def _capture_objects(
    objects: list[ControllerObject],
    specs: list[ResourceSpec],
    endpoint: str,
    collection: list[dict[str, object]],
    site: str,
) -> None:
    # Several specs share rest/networkconf, so each endpoint is captured once.
    if any(item.endpoint == endpoint for item in objects):
        return
    resource_types = tuple(
        sorted(
            spec.resource_type
            for spec in specs
            if spec.endpoint == endpoint and spec.resource_type not in _ALIAS_SKIP
        )
    )
    for obj in collection:
        object_id = obj.get("_id") or obj.get("id")
        if not isinstance(object_id, str) or not object_id:
            continue
        name = obj.get("name")
        objects.append(
            ControllerObject(
                endpoint,
                resource_types,
                object_id,
                name if isinstance(name, str) and name else None,
                site,
            )
        )


def _controller_record(
    resource_type: str, import_id: str, raw: dict[str, object]
) -> ControllerRecord:
    frozen = freeze_value(raw)
    if not isinstance(frozen, FrozenObject):
        raise ValueError("controller record must be an object")
    return ControllerRecord(resource_type, import_id, frozen)


def _enumerate_wireguard(
    ctl: Controller, spec: ResourceSpec, records: list[ControllerRecord] | None = None
) -> list[ImportTarget]:
    """First list WG-server networks, then GET each server's users.

    Import id is "network_id:peer_id" (two-level enumeration).
    Injects network_id into each peer record so derive_identity can construct
    the composite identity — keeping enumerator and state-side logic in sync.
    """
    targets: list[ImportTarget] = []
    nets = [n for n in ctl.collection("rest/networkconf")
            if n.get("vpn_type") == "wireguard-server"]
    for net in nets:
        nid = str(net["_id"])
        for peer in ctl.collection(f"v2/api/site/{{site}}/wireguard/{nid}/users"):
            # Augment the peer with network_id so derive_identity can build the
            # composite "nid:peer_id" without needing a separate parameter.
            record = {**peer, "network_id": nid}
            import_id = derive_identity("wg_two_level", record, ctl.site)  # pragma: no mutate — equivalent: derive_identity's wg_two_level branch builds "{network_id}:{_id}" and never reads site; rule literal + record are exercised by test_wireguard_two_level  # noqa: E501
            if import_id is None:
                continue  # malformed peer (no _id) — skip rather than crash
            if records is not None:
                records.append(_controller_record(spec.resource_type, import_id, record))
            targets.append(ImportTarget(
                spec.resource_type,
                str(peer.get("name") or peer.get("_id") or import_id),
                import_id))
    return targets
