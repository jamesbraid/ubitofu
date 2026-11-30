# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Match controller records to managed addresses and pick what is comparable.

A managed resource is compared through the provider's own read of it at plan
time (``PlanDocument.plan_time_live``): that document already carries provider
attribute names, so every settable public attribute is comparable without a
controller-to-provider field table. The raw controller record decides only
whether the object still exists, which import identity it has, and, for an
object nothing manages yet, what name to suggest. Its keys and value types are
the controller's, not the provider's, so it is never compared against state
and never rendered: an object nothing manages yet takes its values from the
provider's read of it through an import (``reads``), the way ``generate`` does.

The one value-level check that remains is that the plan-time read covers every
path the managed state holds; a managed value the provider did not read cannot
be compared and blocks. A value that changes on the controller between the
plan and the enumeration is not detected here; the plan itself already
compares live against state and configuration, and the window between the two
reads is one command.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping

from .cleaner import apply_generation_normalization, is_settable
from .enumerator import ImportTarget, derive_identity
from .import_emitter import assign_slugs
from .manifest import MANIFEST, ResourceSpec, spec_for_type
from .reconcile_model import (
    ActionVector,
    ControllerProjection,
    ControllerRecord,
    ControllerSnapshot,
    OpenTofuAddress,
    PlanDocument,
    ProjectedControllerResource,
    ProviderSchema,
    ReasonCode,
    parse_opentofu_address,
)
from .secrets import SECRETS
from .values import FrozenObject, FrozenValue, freeze_value


def project_controller_snapshot(
    *,
    plan: PlanDocument,
    controller: ControllerSnapshot,
    schema: ProviderSchema,
    reads: Mapping[OpenTofuAddress, FrozenObject] | None = None,
) -> ControllerProjection:
    """Match records and keep projection-wide blockers separate from local ones.

    ``ControllerProjection.blocking_reasons`` contains failures that cannot be
    attributed to one projected address. Addressable failures belong only on
    ``ProjectedControllerResource.blocking_reasons`` so an unrelated resource
    does not lose its own classification.

    *reads* holds the provider's import read of each controller-only object,
    keyed by the address ``controller_only_imports`` named for it. One without
    a read is present but incomparable.
    """
    reads = {} if reads is None else reads
    schema_by_type = dict(schema.resources)
    candidates = _candidate_values(plan)
    plan_time_live = dict(plan.plan_time_live)
    identity_values = _identity_values(plan)
    new_creates = _new_creates(plan)
    matches: dict[tuple[str, str], list[tuple[OpenTofuAddress, FrozenObject]]] = {}
    projection_blockers: set[ReasonCode] = set()
    projected_by_address: dict[OpenTofuAddress, ProjectedControllerResource] = {}
    covered = set(controller.covered_resource_types)

    manifest_types = {spec.resource_type for spec in MANIFEST}
    candidate_identities: dict[OpenTofuAddress, tuple[str, str]] = {}
    for address, values in candidates.items():
        if address.deposed is not None:
            continue
        if address.resource_type not in manifest_types:
            _add_projected(
                projected_by_address,
                _blocked_projection(
                    address, ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION
                ),
            )
            continue
        if address.resource_type not in covered:
            _add_projected(
                projected_by_address,
                _blocked_projection(address, ReasonCode.STALE_CONTROLLER_OBSERVATION),
            )
            continue
        try:
            spec = spec_for_type(address.resource_type)
            identity = _provider_identity(spec, identity_values.get(address, values))
        except (KeyError, ValueError):
            _add_projected(
                projected_by_address,
                _blocked_projection(
                    address, ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION
                ),
            )
            continue
        if identity is None and address in new_creates:
            # The controller assigns the id on create. Neither run has seen
            # this address, so there is no object to compare: it is a pending
            # create, and no controller record can be matched to it.
            _add_projected(
                projected_by_address,
                ProjectedControllerResource(address, None, (), False, None, ()),
            )
            continue
        if identity is None:
            _add_projected(
                projected_by_address,
                _blocked_projection(
                    address, ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION
                ),
            )
            continue
        key = (address.resource_type, identity)
        candidate_identities[address] = key
        matches.setdefault(key, []).append((address, values))

    ambiguous_keys = {key for key, choices in matches.items() if len(choices) > 1}
    for key in ambiguous_keys:
        _block_choices(projected_by_address, matches[key], key[1])

    seen_records: set[tuple[str, str]] = set()
    unmatched_records: list[tuple[ControllerRecord, ResourceSpec, FrozenObject]] = []
    matched_keys: set[tuple[str, str]] = set()
    for record in sorted(
        controller.records,
        key=lambda item: (item.resource_type, item.import_id, item.name_hint or ""),
    ):
        if record.resource_type not in covered:
            continue
        key = (record.resource_type, record.import_id)
        choices = matches.get(key, [])
        if key in seen_records:
            if choices:
                _block_choices(projected_by_address, choices, record.import_id)
            else:
                projection_blockers.add(
                    ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION
                )
            continue
        seen_records.add(key)
        if len(choices) > 1:
            _block_choices(projected_by_address, choices, record.import_id)
            continue
        resource_schema = schema_by_type.get(record.resource_type)
        if resource_schema is None:
            if choices:
                _block_choices(projected_by_address, choices, record.import_id)
            else:
                projection_blockers.add(
                    ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION
                )
            continue
        spec = spec_for_type(record.resource_type)
        if not choices:
            unmatched_records.append((record, spec, resource_schema))
            continue
        address, managed = choices[0]
        matched_keys.add(key)
        # A managed resource is compared through the provider's own read of
        # it at plan time. The raw controller record proves only that the
        # object still exists: its keys are the controller's, not the
        # provider's, so they are never compared.
        planned = plan_time_live.get(address)
        if planned is None:
            _add_projected(
                projected_by_address,
                _blocked_projection(
                    address,
                    ReasonCode.STALE_CONTROLLER_OBSERVATION,
                    present=True,
                    import_id=record.import_id,
                ),
            )
            continue
        try:
            values, paths = _project_provider_value(spec, planned, resource_schema)
            comparable = _managed_paths_covered(spec, managed, resource_schema, paths)
        except (KeyError, TypeError, ValueError):
            _block_choices(projected_by_address, choices, record.import_id)
            continue
        blockers: tuple[ReasonCode, ...] = ()
        if not comparable:
            blockers = (ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,)
        _add_projected(
            projected_by_address,
            ProjectedControllerResource(
                address, values, paths, True, record.import_id, blockers
            ),
        )

    reserved = {address.absolute for address in candidates}
    targets: list[ImportTarget] = []
    unmatched_by_key: dict[tuple[str, str], tuple[ResourceSpec, FrozenObject]] = {}
    for record, spec, resource_schema in unmatched_records:
        if record.name_hint is None:
            projection_blockers.add(ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION)
            continue
        target = ImportTarget(record.resource_type, record.name_hint, record.import_id)
        targets.append(target)
        unmatched_by_key[(record.resource_type, record.import_id)] = (spec, resource_schema)
    for target, slug in assign_slugs(targets, reserved=reserved):
        spec, resource_schema = unmatched_by_key[(target.resource_type, target.import_id)]
        address = parse_opentofu_address(f"{target.resource_type}.{slug}")
        _add_projected(
            projected_by_address,
            _controller_only_projection(
                address, target.import_id, spec, resource_schema, reads.get(address)
            ),
        )

    for address, key in candidate_identities.items():
        if key in ambiguous_keys or key in matched_keys or key in seen_records:
            continue
        planned = plan_time_live.get(address)
        absence_blockers = (
            (ReasonCode.STALE_CONTROLLER_OBSERVATION,) if planned is not None else ()
        )
        _add_projected(
            projected_by_address,
            ProjectedControllerResource(
                address, None, (), False, key[1], absence_blockers
            ),
        )

    projected = sorted(projected_by_address.values(), key=lambda item: item.address)
    blocking = tuple(sorted(projection_blockers, key=lambda item: item.value))
    digest = _projection_digest(projected, blocking)
    return ControllerProjection(tuple(projected), blocking, digest)


def controller_only_imports(
    projection: ControllerProjection, plan: PlanDocument
) -> tuple[tuple[OpenTofuAddress, str], ...]:
    """Name the import each controller-only object needs for a provider read.

    These are the projected addresses the plan does not hold. Each keeps the
    address the projection assigned it, so the read comes back to the same
    address when the projection runs again with it.
    """
    managed = set(_candidate_values(plan))
    return tuple(
        (item.address, item.import_id)
        for item in projection.resources
        if item.address not in managed and item.present and item.import_id is not None
    )


def _controller_only_projection(
    address: OpenTofuAddress,
    import_id: str,
    spec: ResourceSpec,
    resource_schema: FrozenObject,
    read: FrozenObject | None,
) -> ProjectedControllerResource:
    if read is None:
        return _blocked_projection(
            address,
            ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
            present=True,
            import_id=import_id,
        )
    try:
        values, paths = _project_provider_value(spec, read, resource_schema)
        blockers = _controller_only_blockers(spec, values, resource_schema)
    except (KeyError, TypeError, ValueError):
        return _blocked_projection(
            address,
            ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
            present=True,
            import_id=import_id,
        )
    return ProjectedControllerResource(address, values, paths, True, import_id, blockers)


def _blocked_projection(
    address: OpenTofuAddress,
    reason: ReasonCode,
    *,
    present: bool = False,
    import_id: str | None = None,
) -> ProjectedControllerResource:
    return ProjectedControllerResource(
        address,
        None,
        (),
        present,
        import_id,
        (reason,),
    )


def _block_choices(
    projected: dict[OpenTofuAddress, ProjectedControllerResource],
    choices: list[tuple[OpenTofuAddress, FrozenObject]],
    import_id: str,
) -> None:
    for address, _ in choices:
        _add_projected(
            projected,
            _blocked_projection(
                address,
                ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,
                present=True,
                import_id=import_id,
            ),
        )


def _add_projected(
    projected: dict[OpenTofuAddress, ProjectedControllerResource],
    incoming: ProjectedControllerResource,
) -> None:
    existing = projected.get(incoming.address)
    if existing is None:
        projected[incoming.address] = incoming
        return
    use_incoming_values = existing.values is None and incoming.values is not None
    projected[incoming.address] = ProjectedControllerResource(
        incoming.address,
        incoming.values if use_incoming_values else existing.values,
        incoming.comparable_paths if use_incoming_values else existing.comparable_paths,
        existing.present or incoming.present,
        existing.import_id or incoming.import_id,
        tuple(
            sorted(
                {*existing.blocking_reasons, *incoming.blocking_reasons},
                key=lambda item: item.value,
            )
        ),
    )


def build_controller_snapshot(
    *,
    records: tuple[tuple[str, str, Mapping[str, object]], ...],
    covered_resource_types: tuple[str, ...],
    name_hints: Mapping[tuple[str, str], str] | None = None,
) -> ControllerSnapshot:
    """Copy raw controller payloads into a deterministic immutable snapshot."""
    frozen_records: list[ControllerRecord] = []
    for resource_type, import_id, raw in records:
        frozen = freeze_value(raw)
        if not isinstance(frozen, FrozenObject):
            raise ValueError("controller record must be an object")
        hint = None if name_hints is None else name_hints.get((resource_type, import_id))
        frozen_records.append(ControllerRecord(resource_type, import_id, frozen, hint))
    ordered = tuple(
        sorted(
            frozen_records,
            key=lambda item: (item.resource_type, item.import_id, item.name_hint or ""),
        )
    )
    covered = tuple(sorted(set(covered_resource_types)))
    digest = hashlib.sha256(
        json.dumps(
            {
                "records": [
                    [item.resource_type, item.import_id, item.name_hint, _thaw(item.raw)]
                    for item in ordered
                ],
                "covered": covered,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return ControllerSnapshot(ordered, covered, digest)


def _candidate_values(
    plan: PlanDocument,
) -> dict[OpenTofuAddress, FrozenObject]:
    candidates = {
        address: values for address, values in plan.previous_run_state.resources
    }
    for change in plan.changes:
        value = change.after or change.before
        if value is not None:
            candidates[change.address] = value
    return candidates


def _identity_values(plan: PlanDocument) -> dict[OpenTofuAddress, FrozenObject]:
    """The values that say which controller object each address points at.

    The refresh read names the object the controller holds now. An address the
    refresh found gone keeps the id the previous run recorded, so its absence
    is checked against that id: the planned create it now carries has no id.
    """
    identities = dict(plan.previous_run_state.resources)
    identities.update(
        (address, value) for address, value in plan.plan_time_live if value is not None
    )
    return identities


def _new_creates(plan: PlanDocument) -> frozenset[OpenTofuAddress]:
    """Addresses the plan creates that neither the previous run nor the refresh held."""
    held = {address for address, _ in plan.previous_run_state.resources}
    held.update(address for address, value in plan.plan_time_live if value is not None)
    return frozenset(
        change.address
        for change in plan.changes
        if change.action is ActionVector.CREATE and change.address not in held
    )


def _provider_identity(spec: ResourceSpec, values: FrozenObject) -> str | None:
    raw = _object_dict(values)
    site = str(raw.get("site") or raw.get("id") or "")
    return derive_identity(spec.id_rule, raw, site)


def _project_provider_value(
    spec: ResourceSpec, value: FrozenObject, resource_schema: FrozenObject
) -> tuple[FrozenObject, tuple[tuple[str | int, ...], ...]]:
    return _project_provider_mapping(
        spec, _object_dict(value), _object_dict(resource_schema)
    )


def _project_provider_mapping(
    spec: ResourceSpec, value: dict[str, object], schema: dict[str, object]
) -> tuple[FrozenObject, tuple[tuple[str | int, ...], ...]]:
    block = schema.get("block")
    if not isinstance(block, dict):
        raise ValueError("provider schema block is missing")
    cleaned = _project_block(value, block)
    apply_generation_normalization(spec.generation_normalization, cleaned)
    frozen = freeze_value(cleaned)
    if not isinstance(frozen, FrozenObject):
        raise ValueError("projected controller record must be an object")
    paths = tuple(sorted(_leaf_paths(cleaned)))
    return frozen, paths


def _managed_paths_covered(
    spec: ResourceSpec,
    managed: FrozenObject,
    resource_schema: FrozenObject,
    comparable_paths: tuple[tuple[str | int, ...], ...],
) -> bool:
    _, required_paths = _project_provider_value(spec, managed, resource_schema)
    required = set(required_paths)
    return required.issubset(set(comparable_paths))


def _controller_only_blockers(
    spec: ResourceSpec,
    projected: FrozenObject,
    resource_schema: FrozenObject,
) -> tuple[ReasonCode, ...]:
    values = _object_dict(projected)
    schema = _object_dict(resource_schema)
    block = schema.get("block")
    if not isinstance(block, dict):
        raise ValueError("provider schema block is missing")
    if _missing_required_paths(spec.resource_type, values, block, ()):
        return (ReasonCode.INCOMPARABLE_CONTROLLER_OBSERVATION,)
    return ()


def _missing_required_paths(
    resource_type: str,
    values: dict[str, object],
    block: dict[str, object],
    prefix: tuple[str | int, ...],
) -> bool:
    attributes = block.get("attributes", {})
    if not isinstance(attributes, dict):
        raise ValueError("provider schema attributes are invalid")
    for name, item in attributes.items():
        if not isinstance(name, str) or not isinstance(item, dict):
            raise ValueError("provider schema attribute is invalid")
        path = (*prefix, name)
        if not is_settable(item):
            continue
        excluded = bool(item.get("sensitive") or item.get("write_only"))
        if item.get("required"):
            if excluded:
                if not _has_secret_binding(resource_type, path):
                    return True
                continue
            if name not in values or values[name] is None:
                return True
        nested = item.get("nested_type")
        if not isinstance(nested, dict) or name not in values:
            continue
        nested_attributes = nested.get("attributes")
        if not isinstance(nested_attributes, dict):
            raise ValueError("provider nested attributes are invalid")
        nested_block: dict[str, object] = {"attributes": nested_attributes}
        raw = values[name]
        if nested.get("nesting_mode") == "single":
            if not isinstance(raw, dict) or _missing_required_paths(
                resource_type, raw, nested_block, path
            ):
                return True
            continue
        if not isinstance(raw, list):
            return True
        for index, entry in enumerate(raw):
            if not isinstance(entry, dict) or _missing_required_paths(
                resource_type, entry, nested_block, (*path, index)
            ):
                return True
    block_types = block.get("block_types", {})
    if not isinstance(block_types, dict):
        raise ValueError("provider schema block types are invalid")
    for name, item in block_types.items():
        if not isinstance(name, str) or not isinstance(item, dict):
            raise ValueError("provider schema block type is invalid")
        block_type_body = item.get("block")
        min_items = item.get("min_items", 0)
        if (
            not isinstance(block_type_body, dict)
            or not isinstance(min_items, int)
            or isinstance(min_items, bool)
            or min_items < 0
        ):
            raise ValueError("provider schema block type is invalid")
        if name not in values:
            if min_items > 0:
                return True
            continue
        raw = values[name]
        if not isinstance(raw, list) or len(raw) < min_items:
            return True
        for index, entry in enumerate(raw):
            if not isinstance(entry, dict) or _missing_required_paths(
                resource_type, entry, block_type_body, (*prefix, name, index)
            ):
                return True
    return False


def _has_secret_binding(
    resource_type: str, path: tuple[str | int, ...]
) -> bool:
    attribute = ".".join(str(part) for part in path if not isinstance(part, int))
    return any(
        rule.resource_type == resource_type and rule.attr == attribute
        for rule in SECRETS
    )


def _project_block(value: dict[str, object], block: dict[str, object]) -> dict[str, object]:
    projected: dict[str, object] = {}
    attributes = block.get("attributes", {})
    if not isinstance(attributes, dict):
        raise ValueError("provider schema attributes are invalid")
    for name, item in attributes.items():
        if not isinstance(item, dict):
            raise ValueError("provider schema attribute is invalid")
        if item.get("sensitive") or item.get("write_only"):
            continue
        if not is_settable(item) or name not in value:
            continue
        raw = value[name]
        nested = item.get("nested_type")
        if isinstance(nested, dict):
            if raw is None:
                # State holds `null` for an unset nested object (every
                # resource's `timeouts`, for one). Nothing to compare.
                continue
            nested_attributes = nested.get("attributes")
            if not isinstance(nested_attributes, dict):
                raise ValueError("provider nested attributes are invalid")
            nested_block: dict[str, object] = {"attributes": nested_attributes}
            mode = nested.get("nesting_mode")
            if mode == "single":
                if not isinstance(raw, dict):
                    raise ValueError("provider nested object is invalid")
                projected[name] = _project_block(raw, nested_block)
            else:
                if not isinstance(raw, list):
                    raise ValueError("provider nested collection is invalid")
                projected[name] = [
                    _project_block(item_value, nested_block)
                    for item_value in raw
                    if isinstance(item_value, dict)
                ]
            continue
        if not _secret_shaped(name, raw):
            projected[name] = raw
    block_types = block.get("block_types", {})
    if not isinstance(block_types, dict):
        raise ValueError("provider schema block types are invalid")
    for name, item in block_types.items():
        if not isinstance(item, dict) or not isinstance(item.get("block"), dict):
            raise ValueError("provider schema block type is invalid")
        if name not in value:
            continue
        raw = value[name]
        if not isinstance(raw, list):
            raw = [raw]
        projected[name] = [
            _project_block(entry, item["block"])
            for entry in raw
            if isinstance(entry, dict)
        ]
    return projected


_SECRET_NAME = re.compile(
    r"credential|private_key|passphrase|secret|token|password|api_key", re.IGNORECASE
)
_PUBLIC_NAME = re.compile(r"public", re.IGNORECASE)
_B64_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def _secret_shaped(name: str, value: object) -> bool:
    if isinstance(value, str):
        if not value or _PUBLIC_NAME.search(name):
            return False
        return bool(_SECRET_NAME.search(name) or _B64_KEY.fullmatch(value))
    if isinstance(value, dict):
        return any(_secret_shaped(str(key), item) for key, item in value.items())
    if isinstance(value, list):
        return any(_secret_shaped(name, item) for item in value)
    return False


def _leaf_paths(value: object, prefix: tuple[str | int, ...] = ()) -> set[tuple[str | int, ...]]:
    if isinstance(value, dict):
        if not value:
            return {prefix}
        return {
            path
            for key, item in value.items()
            for path in _leaf_paths(item, (*prefix, key))
        }
    if isinstance(value, list):
        if not value:
            return {prefix}
        return {
            path
            for index, item in enumerate(value)
            for path in _leaf_paths(item, (*prefix, index))
        }
    return {prefix}


def _object_dict(value: FrozenObject) -> dict[str, object]:
    thawed = _thaw(value)
    if not isinstance(thawed, dict):
        raise TypeError("frozen object did not thaw to an object")
    return thawed


def _thaw(value: FrozenValue) -> object:
    if isinstance(value, FrozenObject):
        return {key: _thaw(item) for key, item in value.items}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _projection_digest(
    projected: list[ProjectedControllerResource], blocking: tuple[ReasonCode, ...]
) -> str:
    payload = {
        "resources": [
            {
                "address": _address_payload(item.address),
                "values": _thaw(item.values),
                "paths": [list(path) for path in item.comparable_paths],
                "present": item.present,
                "import_id": item.import_id,
                "blocking": [reason.value for reason in item.blocking_reasons],
            }
            for item in projected
        ],
        "blocking": [reason.value for reason in blocking],
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _address_payload(address: OpenTofuAddress) -> dict[str, object]:
    return {
        "absolute": address.absolute,
        "module": address.module,
        "mode": address.mode,
        "resource_type": address.resource_type,
        "name": address.name,
        "index": address.index,
        "deposed": address.deposed,
    }
