# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Strict headers for JSON emitted by the OpenTofu subprocess boundary."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from .errors import ExternalDocumentError
from .reconcile_model import (
    ActionVector,
    OpenTofuAddress,
    PlanDocument,
    ProviderSchema,
    ResourceChange,
    StateDocument,
    parse_opentofu_address,
)
from .values import FrozenObject, freeze_value

_FORMAT_VERSION = re.compile(r"^(\d+)\.(\d+)$")


@dataclass(frozen=True)
class DocumentHeader:
    kind: Literal["plan", "state", "provider_schema"]
    format_version: tuple[int, int]


@dataclass(frozen=True)
class PlanDiagnostic:
    """One error a plan reported, with the resource address it names, if any."""

    summary: str
    address: str | None


def parse_plan_diagnostics(stream: str) -> tuple[PlanDiagnostic, ...]:
    """Collect the error diagnostics from a ``plan -json`` message stream.

    Every line is one JSON message. Only diagnostics matter here; a provider
    that fails to read a resource names its address in the diagnostic.
    """
    diagnostics: list[PlanDiagnostic] = []
    for line in stream.splitlines():
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as error:
            raise ExternalDocumentError("plan", "json", "malformed JSON") from error
        if not isinstance(message, Mapping) or message.get("type") != "diagnostic":
            continue
        diagnostic = message.get("diagnostic")
        if not isinstance(diagnostic, Mapping):
            raise ExternalDocumentError("plan", "diagnostic", "invalid document")
        summary = diagnostic.get("summary")
        address = diagnostic.get("address")
        if not isinstance(summary, str) or not isinstance(address, str | None):
            raise ExternalDocumentError("plan", "diagnostic", "invalid document")
        if diagnostic.get("severity") == "error":
            diagnostics.append(PlanDiagnostic(summary, address or None))
    return tuple(diagnostics)


def validate_document_header(
    value: object,
    *,
    kind: Literal["plan", "state", "provider_schema"],
) -> tuple[DocumentHeader, Mapping[str, object]]:
    if not isinstance(value, Mapping):
        raise ExternalDocumentError(kind, "document", "invalid document")
    version = value.get("format_version")
    if not isinstance(version, str):
        raise ExternalDocumentError(kind, "format_version", "missing field")
    match = _FORMAT_VERSION.fullmatch(version)
    if match is None:
        raise ExternalDocumentError(kind, "format_version", "invalid document")
    parsed = (int(match.group(1)), int(match.group(2)))
    if parsed[0] != 1:
        raise ExternalDocumentError(kind, "format_version", "unsupported format version")
    if kind == "plan":
        errored = value.get("errored")
        if not isinstance(errored, bool):
            raise ExternalDocumentError(kind, "errored", "missing field")
        if errored:
            raise ExternalDocumentError(kind, "errored", "plan reported errors")
    return DocumentHeader(kind, parsed), value


def parse_plan_document(value: object) -> PlanDocument:
    """Decode only reconciliation facts from a saved OpenTofu plan document."""
    header, document = validate_document_header(value, kind="plan")
    primary = _change_list(document, "resource_changes")
    drift = _change_list(document, "resource_drift")
    if "prior_state" in document:
        prior_raw = _mapping_field(document, "prior_state", kind="plan")
        refreshed = parse_state_document(prior_raw)
        # OpenTofu omits resource_changes when nothing is configured or held,
        # as on a first run from a module with no resources yet. An object
        # the refresh read has a change entry, even a no-op.
        if refreshed.resources and document.get("resource_changes") is None:
            raise ExternalDocumentError("plan", "resource_changes", "missing field")
    else:
        # OpenTofu omits an empty prior_state, which is also what a refresh
        # leaves when the controller deleted every managed object. Those
        # deletions are drift entries and only creates can remain to plan.
        if any(
            change.action is not ActionVector.CREATE
            or change.before is not None
            or change.after is None
            for change in primary
        ):
            raise ExternalDocumentError("plan", "prior_state", "missing field")
        refreshed = StateDocument(())
    changes_by_address = _by_address(primary, "resource_changes")
    live_by_address: dict[OpenTofuAddress, FrozenObject | None] = dict(refreshed.resources)
    for change in primary:
        if change.address not in live_by_address:
            live_by_address[change.address] = change.before
        elif change.address.mode == "managed" and change.before != live_by_address[change.address]:
            # A change plans from the refreshed object. One that starts
            # anywhere else was not planned from this prior_state.
            raise ExternalDocumentError("plan", "resource_changes", "invalid document")
    for address in _by_address(drift, "resource_drift"):
        live_by_address.setdefault(address, None)  # noqa: E501  # pragma: no mutate — equivalent: None is the default
    return PlanDocument(
        format_version=header.format_version,
        previous_run_state=_previous_run_state(refreshed, drift),
        refreshed_state=refreshed,
        changes=tuple(changes_by_address[key] for key in sorted(changes_by_address)),
        plan_time_live=tuple(sorted(live_by_address.items(), key=lambda item: item[0])),
    )


def _by_address(
    changes: tuple[ResourceChange, ...], field: str
) -> dict[OpenTofuAddress, ResourceChange]:
    by_address = {change.address: change for change in changes}
    if len(by_address) != len(changes):
        raise ExternalDocumentError("plan", field, "invalid document")
    return by_address


def _previous_run_state(
    refreshed: StateDocument, drift: tuple[ResourceChange, ...]
) -> StateDocument:
    """Undo the refresh: put each drifted object back as the previous run left it.

    A refresh can change an object or lose it, never invent one, so a drift
    entry is an update whose ``after`` is the refreshed value or a delete of an
    address the refreshed state no longer holds. Anything else means
    ``prior_state`` is not the refresh these entries describe, and the merge
    base cannot be rebuilt from it.
    """
    values = dict(refreshed.resources)
    masks = dict(refreshed.sensitive_values)
    identities = dict(refreshed.identities)
    for change in drift:
        current = values.get(change.address)
        if change.before is None:
            raise ExternalDocumentError("plan", "resource_drift", "invalid document")
        if change.action is ActionVector.UPDATE:
            consistent = current is not None and change.after == current
        elif change.action is ActionVector.DELETE:
            consistent = current is None and change.after is None
        else:
            consistent = False  # pragma: no mutate — equivalent: None is just as falsy
        if not consistent:
            raise ExternalDocumentError("plan", "resource_drift", "invalid document")
        values[change.address] = change.before
        masks[change.address] = change.before_sensitive
        if change.before_identity is None:
            identities.pop(change.address, None)
        else:
            identities[change.address] = change.before_identity
    ordered = sorted(values)
    return StateDocument(
        tuple((address, values[address]) for address in ordered),
        tuple((address, masks[address]) for address in ordered if address in masks),
        tuple((address, identities[address]) for address in ordered if address in identities),
    )


def parse_state_document(value: object) -> StateDocument:
    """Decode resource identities and provider values from a state-shaped document."""
    _, document = validate_document_header(value, kind="state")
    values = _mapping_field(document, "values", kind="state")
    root = values.get("root_module")
    if root is None:
        return StateDocument(())
    if not isinstance(root, Mapping):
        raise ExternalDocumentError("state", "root_module", "invalid document")
    resources = _state_module_resources(root)
    by_address: dict[OpenTofuAddress, _StateRow] = {}
    for row in resources:
        if row[0] in by_address:
            raise ExternalDocumentError("state", "address", "invalid document")
        by_address[row[0]] = row
    ordered = tuple(by_address[address] for address in sorted(by_address))
    return StateDocument(
        tuple((address, frozen) for address, frozen, _, _ in ordered),
        tuple((address, sensitive) for address, _, sensitive, _ in ordered),
        tuple(
            (address, identity)
            for address, _, _, identity in ordered
            if identity is not None
        ),
    )


def parse_pulled_state(value: object) -> StateDocument:
    """Decode each instance's address, stored attributes and identity from raw state.

    ``tofu show -json`` renders state through the installed provider's
    schemas, and it refuses an instance stored under an older schema version
    until a plan or apply has upgraded it. Raw state from ``tofu state pull``
    needs no schema, so it still reads after a provider upgrade. Its
    attributes are what the older provider stored, with one difference from
    show -json: a dynamically typed value stays wrapped with its type, and
    the UniFi provider declares none. Raw state keeps sensitivity as
    attribute paths rather than a mask, so no mask is decoded. *value* is
    None when there is no state yet.
    """
    if value is None:
        return StateDocument(())
    document = _mapping(value, "state", "document")
    if document.get("version") != 4:
        raise ExternalDocumentError("state", "version", "unsupported format version")
    resources = document.get("resources", [])
    if not isinstance(resources, list):
        raise ExternalDocumentError("state", "resources", "invalid document")
    values: dict[OpenTofuAddress, FrozenObject] = {}
    identities: dict[OpenTofuAddress, FrozenObject] = {}
    for raw_resource in resources:
        resource = _mapping(raw_resource, "state", "resource")
        instances = resource.get("instances")
        if not isinstance(instances, list):
            raise ExternalDocumentError("state", "instances", "invalid document")
        for raw_instance in instances:
            instance = _mapping(raw_instance, "state", "instance")
            address = _pulled_address(resource, instance)
            if address in values:
                raise ExternalDocumentError("state", "address", "invalid document")
            values[address] = _frozen_object(instance.get("attributes"), "state", "attributes")
            identity = _optional_identity(instance.get("identity"), "state")
            if identity is not None:
                identities[address] = identity
    ordered = sorted(values)
    return StateDocument(
        tuple((address, values[address]) for address in ordered),
        identities=tuple(
            (address, identities[address]) for address in ordered if address in identities
        ),
    )


def _pulled_address(
    resource: Mapping[str, object], instance: Mapping[str, object]
) -> OpenTofuAddress:
    module = resource.get("module")
    mode = resource.get("mode")
    resource_type = resource.get("type")
    name = resource.get("name")
    index = instance.get("index_key")
    deposed = instance.get("deposed")
    # Any other field of the wrong type renders an address that either fails
    # to parse or parses back to different fields, both refused below.
    if mode not in {"managed", "data"} or (deposed is not None and not isinstance(deposed, str)):
        raise ExternalDocumentError("state", "address", "invalid document")
    # OpenTofu prints a string key's non-ASCII characters as they are.
    key = json.dumps(index, ensure_ascii=False)  # noqa: E501  # pragma: no mutate — equivalent: None is as falsy as False
    absolute = "".join((
        "" if module is None else f"{module}.",
        "data." if mode == "data" else "",
        f"{resource_type}.{name}",
        "" if index is None else f"[{key}]",
    ))
    try:
        parsed = parse_opentofu_address(absolute, deposed=deposed)
    except ValueError as error:
        raise ExternalDocumentError("state", "address", "invalid document") from error
    if (parsed.module, parsed.resource_type, parsed.name, parsed.index) != (
        module,
        resource_type,
        name,
        index,
    ):
        raise ExternalDocumentError("state", "address", "invalid document")
    return parsed


def parse_provider_schema(value: object) -> ProviderSchema:
    """Decode resource schema objects while ignoring provider JSON minor extensions."""
    _, document = validate_document_header(value, kind="provider_schema")
    providers = _mapping_field(document, "provider_schemas", kind="provider_schema")
    resources: dict[str, FrozenObject] = {}
    data_sources: dict[str, FrozenObject] = {}
    for provider in providers.values():
        if not isinstance(provider, Mapping):
            raise ExternalDocumentError("provider_schema", "provider", "invalid document")
        _collect_schemas(provider, "resource_schemas", resources)
        _collect_schemas(provider, "data_source_schemas", data_sources)
    return ProviderSchema(
        tuple(sorted(resources.items())), tuple(sorted(data_sources.items()))
    )


def _collect_schemas(
    provider: Mapping[object, object], section: str, collected: dict[str, FrozenObject]
) -> None:
    raw_schemas = provider.get(section, {})
    if not isinstance(raw_schemas, Mapping):
        raise ExternalDocumentError("provider_schema", section, "invalid document")
    for resource_type, raw_schema in raw_schemas.items():
        if not isinstance(resource_type, str):
            raise ExternalDocumentError("provider_schema", "resource_type", "invalid document")
        _validate_provider_resource_schema(raw_schema)
        schema = _frozen_object(raw_schema, "provider_schema", "resource_schema")
        existing = collected.get(resource_type)
        if existing is not None and existing != schema:
            raise ExternalDocumentError("provider_schema", "resource_type", "invalid document")
        collected[resource_type] = schema


def _validate_provider_resource_schema(value: object) -> None:
    resource = _mapping(value, "provider_schema", "resource_schema")
    block = _mapping(resource.get("block"), "provider_schema", "block")
    _validate_provider_block(block)


def _validate_provider_block(block: Mapping[str, object]) -> None:
    attributes = _mapping(
        block.get("attributes", {}), "provider_schema", "attributes"
    )
    for value in attributes.values():
        attribute = _mapping(value, "provider_schema", "attribute")
        has_type = "type" in attribute
        has_nested_type = "nested_type" in attribute
        if not has_type and not has_nested_type:
            raise ExternalDocumentError(
                "provider_schema", "attribute", "invalid document"
            )
        if not has_nested_type:
            _validate_cty_type(attribute["type"])
            continue
        nested_value = attribute["nested_type"]
        nested = _mapping(nested_value, "provider_schema", "nested_type")
        if nested.get("nesting_mode") not in {"single", "list", "set", "map"}:
            raise ExternalDocumentError(
                "provider_schema", "nesting_mode", "invalid document"
            )
        nested_attributes = _mapping(
            nested.get("attributes"), "provider_schema", "attributes"
        )
        _validate_provider_block({"attributes": nested_attributes})

    block_types = _mapping(
        block.get("block_types", {}), "provider_schema", "block_types"
    )
    for value in block_types.values():
        block_type = _mapping(value, "provider_schema", "block_type")
        if block_type.get("nesting_mode") not in {"single", "list", "set", "map"}:
            raise ExternalDocumentError(
                "provider_schema", "nesting_mode", "invalid document"
            )
        nested_block = _mapping(
            block_type.get("block"), "provider_schema", "block"
        )
        _validate_provider_block(nested_block)


def _validate_cty_type(value: object) -> None:
    if isinstance(value, str):
        if value not in {"bool", "dynamic", "number", "string"}:
            raise ExternalDocumentError("provider_schema", "type", "invalid document")
        return
    if not isinstance(value, list) or len(value) != 2 or not isinstance(value[0], str):
        raise ExternalDocumentError("provider_schema", "type", "invalid document")
    kind, child = value
    if kind in {"list", "map", "set"}:
        _validate_cty_type(child)
        return
    if kind == "tuple" and isinstance(child, list):
        for item in child:
            _validate_cty_type(item)
        return
    if kind == "object" and isinstance(child, Mapping) and all(
        isinstance(name, str) for name in child
    ):
        for item in child.values():
            _validate_cty_type(item)
        return
    raise ExternalDocumentError("provider_schema", "type", "invalid document")


_StateRow = tuple[OpenTofuAddress, FrozenObject, FrozenObject, FrozenObject | None]


def _state_module_resources(module: Mapping[str, object]) -> list[_StateRow]:
    resources: list[_StateRow] = []
    raw_resources = module.get("resources", [])
    if not isinstance(raw_resources, list):
        raise ExternalDocumentError("state", "resources", "invalid document")
    for row in raw_resources:
        row_map = _mapping(row, "state", "resource")
        address = _address(row_map, kind="state")
        resources.append((
            address,
            _frozen_object(row_map.get("values"), "state", "values"),
            _sensitivity_mask(
                row_map.get("sensitive_values", {}), "state", "sensitive_values"
            ),
            _optional_identity(row_map.get("identity"), "state"),
        ))
    children = module.get("child_modules", [])
    if not isinstance(children, list):
        raise ExternalDocumentError("state", "child_modules", "invalid document")
    for child in children:
        resources.extend(_state_module_resources(_mapping(child, "state", "child_modules")))
    return resources


def _change_list(document: Mapping[str, object], field: str) -> tuple[ResourceChange, ...]:
    raw = document.get(field)
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ExternalDocumentError("plan", field, "invalid document")
    return tuple(_resource_change(item) for item in raw)


def _resource_change(value: object) -> ResourceChange:
    row = _mapping(value, "plan", "resource_change")
    address = _address(row, kind="plan")
    change = _mapping_field(row, "change", kind="plan")
    actions = change.get("actions")
    if not isinstance(actions, list) or not all(isinstance(item, str) for item in actions):
        raise ExternalDocumentError("plan", "actions", "invalid document")
    try:
        action = ActionVector(tuple(actions))
    except ValueError as error:
        raise ExternalDocumentError("plan", "actions", "invalid document") from error
    before = _optional_frozen_object(change.get("before"), "before")
    after = _optional_frozen_object(change.get("after"), "after")
    after_unknown = _frozen_object(change.get("after_unknown"), "plan", "after_unknown")
    before_sensitive = _optional_mask(change, "before_sensitive")
    after_sensitive = _optional_mask(change, "after_sensitive")
    return ResourceChange(
        address,
        action,
        before,
        after,
        after_unknown,
        before_sensitive,
        after_sensitive,
        _optional_identity(change.get("before_identity"), "plan"),
        _optional_identity(change.get("after_identity"), "plan"),
    )


def _optional_identity(value: object, kind: str) -> FrozenObject | None:
    return None if value is None else _frozen_object(value, kind, "identity")


def _optional_mask(value: Mapping[str, object], field: str) -> FrozenObject:
    raw = value.get(field, {})
    return _sensitivity_mask(raw, "plan", field, allow_root_false=True)


def _sensitivity_mask(
    value: object, kind: str, field: str, *, allow_root_false: bool = False
) -> FrozenObject:
    if value is False and allow_root_false:
        return FrozenObject(())
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise ExternalDocumentError(kind, field, "invalid document")
    _validate_sensitivity_mask(value, kind, field)
    return _frozen_object(value, kind, field)


def _validate_sensitivity_mask(value: object, kind: str, field: str) -> None:
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise ExternalDocumentError(kind, field, "invalid document")
        for item in value.values():
            _validate_sensitivity_mask(item, kind, field)
        return
    if isinstance(value, list):
        for item in value:
            _validate_sensitivity_mask(item, kind, field)
        return
    if not isinstance(value, bool):
        raise ExternalDocumentError(kind, field, "invalid document")


def _address(
    row: Mapping[str, object], *, kind: Literal["plan", "state"]
) -> OpenTofuAddress:
    absolute = row.get("address")
    mode = row.get("mode")
    resource_type = row.get("type")
    name = row.get("name")
    module = row.get("module_address")
    index = row.get("index")
    deposed = row.get("deposed")
    if (
        not isinstance(absolute, str)
        or mode not in {"managed", "data"}
        or not isinstance(resource_type, str)
        or not isinstance(name, str)
        or (module is not None and not isinstance(module, str))
        or (index is not None and not isinstance(index, str | int))
        or isinstance(index, bool)
        or (deposed is not None and not isinstance(deposed, str))
    ):
        raise ExternalDocumentError(kind, "address", "invalid document")
    try:
        parsed = parse_opentofu_address(absolute, deposed=deposed)
    except ValueError as error:
        raise ExternalDocumentError(kind, "address", "invalid document") from error
    if (
        parsed.module != module
        or parsed.mode != mode
        or parsed.resource_type != resource_type
        or parsed.name != name
        or parsed.index != index
    ):
        raise ExternalDocumentError(kind, "address", "invalid document")
    return parsed


def _mapping_field(
    value: Mapping[str, object], field: str, *, kind: Literal["plan", "state", "provider_schema"]
) -> Mapping[str, object]:
    return _mapping(value.get(field), kind, field)


def _mapping(value: object, kind: str, field: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise ExternalDocumentError(kind, field, "invalid document")
    return value


def _frozen_object(value: object, kind: str, field: str) -> FrozenObject:
    try:
        frozen = freeze_value(value)
    except ValueError as error:
        raise ExternalDocumentError(kind, field, "invalid document") from error
    if not isinstance(frozen, FrozenObject):
        raise ExternalDocumentError(kind, field, "invalid document")
    return frozen


def _optional_frozen_object(value: object, field: str) -> FrozenObject | None:
    return None if value is None else _frozen_object(value, "plan", field)
