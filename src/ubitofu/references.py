# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Point generated HCL at other objects by reference instead of literal id.

A controller re-key, such as Network 11 replacing 24-hex ids with UUIDs,
leaves every literal id in committed HCL stale. Generated resources therefore
refer to the objects they point at through ``<type>.<name>.id``, and to
objects ubitofu does not manage through a provider data source looked up by
name, so the next re-key only touches import blocks.

The rewrite itself is the id migration planner run over the candidate module.
This module decides what each enumerated id maps to, which occurrences may
become references, which data blocks the result needs, and which edges of a
reference cycle stay literal. Its only facts are the served provider schema,
the generated plan values and ubitofu's own controller enumeration.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from .enumerator import ImportTarget
from .hcl_index import ByteSpan
from .hcl_writer import render_data
from .id_migration import (
    FindingReason,
    IdFinding,
    IdMigrationPlan,
    IdReplacement,
    ReferenceReplacement,
    _block_addresses,
    _escaped,
    is_object_id,
    plan_id_migration,
)
from .import_emitter import assign_slugs
from .manifest import spec_for_type
from .module_index import ModuleIndex, _within, reindex_module
from .outcomes import OutcomeItem
from .reconcile_model import ControllerObject, ProviderSchema
from .values import FrozenObject, FrozenValue

# Rules whose import id ends in the object's own id. Devices and clients are
# keyed by MAC, which a re-key leaves alone and which other resources store
# as a MAC, and singletons are keyed by site name; neither is a reference.
_OBJECT_ID_RULES = frozenset({"_id", "site:_id", "wg_two_level"})
_LOOKUP_ARGUMENT = "name"
_SITE_ARGUMENT = "site"
_IGNORED_ARGUMENTS = frozenset({_SITE_ARGUMENT, "timeouts"})

_LeafLookup = Callable[[str, tuple[str | int, ...]], Mapping[str, object] | None]


@dataclass(frozen=True)
class ManagedObject:
    """A resource this module imports, with the id its provider reports."""

    address: str
    resource_type: str
    import_id: str
    provider_id: str


@dataclass(frozen=True)
class DataLookup:
    """A data block that finds one unmanaged object by a unique name."""

    address: str
    data_type: str
    label: str
    arguments: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ReferenceTargets:
    """What every enumerated object id becomes in generated HCL.

    ``unresolvable`` holds the ids of enumerated objects that are neither
    imported nor findable by a served data source, so they stay literal.
    """

    mapping: tuple[tuple[str, IdReplacement], ...]
    lookups: tuple[tuple[str, DataLookup], ...]
    unresolvable: frozenset[str]


@dataclass(frozen=True)
class BrokenEdge:
    """One reference kept literal so the module has no dependency cycle."""

    owner: str
    target: str
    attribute_paths: tuple[tuple[str | int, ...], ...]


@dataclass(frozen=True)
class ReferencePlan:
    """The rewritten sources, the data blocks they need, and every literal left."""

    plan: IdMigrationPlan
    candidates: tuple[tuple[PurePosixPath, bytes], ...]
    lookups: tuple[DataLookup, ...]
    broken: tuple[BrokenEdge, ...]
    findings: tuple[IdFinding, ...]


def managed_object(
    *, address: str, resource_type: str, import_id: str, values: FrozenObject
) -> ManagedObject | None:
    """Return the referenceable identity of one generated resource, if it has one.

    The reference reads the provider's ``id``, so it is only correct when that
    id is the object id other resources store: the import id itself, or its
    last component for composite ids such as a WireGuard peer's
    ``network_id:peer_id``.
    """
    provider_id = dict(values.items).get("id")
    if not isinstance(provider_id, str) or provider_id != _object_id(resource_type, import_id):
        return None
    if not is_object_id(provider_id):
        return None
    return ManagedObject(address, resource_type, import_id, provider_id)


def importing_object(
    *, address: str, resource_type: str, import_id: str
) -> ManagedObject | None:
    """Return the referenceable identity of a resource the module is about to import.

    It has no provider ``id`` yet. Importing it gives it the id managed_object
    expects of an imported resource, so that id stands in.
    """
    object_id = _object_id(resource_type, import_id)
    if object_id is None or not is_object_id(object_id):
        return None
    return ManagedObject(address, resource_type, import_id, object_id)


def _object_id(resource_type: str, import_id: str) -> str | None:
    try:
        rule = spec_for_type(resource_type).id_rule
    except KeyError:
        return None
    if rule not in _OBJECT_ID_RULES:
        return None
    return import_id if rule == "_id" else import_id.rsplit(":", 1)[-1]  # noqa: E501  # pragma: no mutate — equivalent: a bare object id has no colon, so every rsplit or split variant and either branch give the same last component; this also hides split and a bare id under a composite rule, and test_managed_identity_follows_the_id_rule_and_the_provider_id covers the three-part split


def reference_targets(
    *,
    managed: Iterable[ManagedObject],
    objects: Iterable[ControllerObject],
    schema: ProviderSchema,
    module: ModuleIndex | None = None,
) -> ReferenceTargets:
    """Map each managed id to its resource and each unmanaged id to a lookup.

    With *module*, an object one of its data blocks already finds is mapped to
    that block, and a new lookup never takes an address the module holds.
    """
    mapping: dict[str, IdReplacement] = {}
    for item in sorted(managed, key=lambda value: value.address):
        if item.provider_id in mapping:
            raise ValueError(f"object id {item.provider_id} is imported twice")
        mapping[item.provider_id] = ReferenceReplacement(
            f"{item.address}.id", import_id=item.provider_id
        )
    data_schemas = dict(schema.data_sources)
    existing = {} if module is None else _existing_lookups(module)
    taken = set() if module is None else {
        address.removeprefix("data.")
        for address in _block_addresses(module)
        if address.startswith("data.")
    }
    by_endpoint: dict[str, dict[str, ControllerObject]] = {}
    for obj in objects:
        by_endpoint.setdefault(obj.endpoint, {}).setdefault(obj.object_id, obj)
    pending: list[tuple[str, ControllerObject, tuple[tuple[str, str], ...]]] = []
    unresolvable: set[str] = set()
    for _, members in sorted(by_endpoint.items()):
        names: dict[str, int] = {}
        for obj in members.values():
            if obj.name is not None:
                names[obj.name] = names.get(obj.name, 0) + 1
        for object_id, obj in sorted(members.items()):
            if object_id in mapping or not is_object_id(object_id):
                continue
            data_type = _data_type(obj, data_schemas)
            # A data source returns the first object with the name it is given,
            # so a shared name would resolve to whichever the controller lists
            # first.
            if data_type is None or obj.name is None or names[obj.name] != 1:
                unresolvable.add(object_id)
                continue
            arguments = [(_LOOKUP_ARGUMENT, obj.name)]
            if _SITE_ARGUMENT in _arguments(data_schemas[data_type]):
                arguments.append((_SITE_ARGUMENT, obj.site))
            reused = existing.get((data_type, tuple(sorted(arguments))))
            if reused is not None:
                mapping[object_id] = ReferenceReplacement(f"{reused}.id")
                continue
            pending.append((data_type, obj, tuple(arguments)))
    lookups: dict[str, DataLookup] = {}
    # pragma: no mutate start — equivalent: respelling the "" fallbacks; only named
    # objects reach pending. The and mutant in the sort key is not equivalent and
    # test_lookup_slugs_follow_the_object_name_not_its_id covers it
    ordered = [
        ImportTarget(data_type, obj.name or "", obj.object_id)
        for data_type, obj, _ in sorted(
            pending, key=lambda item: (item[0], item[1].name or "", item[1].object_id)
        )
    ]
    # pragma: no mutate end
    assigned = assign_slugs(ordered, reserved=taken)
    arguments_by_id = {obj.object_id: arguments for _, obj, arguments in pending}
    for target, slug in assigned:
        address = f"data.{target.resource_type}.{slug}"
        lookups[target.import_id] = DataLookup(
            address, target.resource_type, slug, arguments_by_id[target.import_id]
        )
        mapping[target.import_id] = ReferenceReplacement(f"{address}.id")
    return ReferenceTargets(
        tuple(sorted(mapping.items())),
        tuple(sorted(lookups.items())),
        frozenset(unresolvable),
    )


def _existing_lookups(
    module: ModuleIndex,
) -> dict[tuple[str, tuple[tuple[str, str], ...]], str]:
    """Key each data block whose every argument is a plain string by those arguments.

    Anything else in a block, such as a nested block, a meta-argument or an
    expression, may change which object it finds, so it is never reused.
    """
    found: dict[tuple[str, tuple[tuple[str, str], ...]], str] = {}
    for source in module.sources:
        if not source.active or source.hcl is None:
            continue
        index = source.hcl
        for block in index.blocks:
            key = block.key
            if key.kind != "data" or key.parents or len(key.labels) != 2:
                continue
            if any(other.key.parents[:1] == (("data", key.labels),) for other in index.blocks):  # noqa: E501  # pragma: no mutate — equivalent: a longer prefix only misses deeper blocks, and every deeper block sits inside a first-level one that still matches; this also hides the rest of the line, which test_appended_lookup_reuses_an_identical_data_block_and_never_duplicates_one covers
                continue
            literals = {
                literal.whole: source.source[literal.content.start : literal.content.end]
                for literal in index.strings
                if literal.attribute[0] == key
            }
            arguments: list[tuple[str, str]] = []
            for attribute in index.attributes:
                if attribute.block != key:
                    continue
                content = literals.get(attribute.expression)
                if content is None or _escaped(content):
                    break
                arguments.append((attribute.name, content.decode()))
            else:
                address = "data." + ".".join(key.labels)
                lookup = (key.labels[0], tuple(sorted(arguments)))
                found[lookup] = min(address, found.get(lookup, address))
    return found


def plan_references(
    *,
    module: ModuleIndex,
    targets: ReferenceTargets,
    schema: ProviderSchema,
    owners: frozenset[str] | None,
    data_path: PurePosixPath | None,
) -> ReferencePlan:
    """Rewrite literal ids inside *owners* and add the data blocks they need.

    *module* must already contain the rendered owners; *data_path* is the
    owned source the data blocks are appended to. Without *owners* every
    block in the module is rewritten, and targets with lookups need a
    *data_path*.
    """
    mapping = dict(targets.mapping)
    lookups = dict(targets.lookups)
    blocks = {resource_type: _block(value) for resource_type, value in schema.resources}
    target_of = {
        old_id: _target_address(replacement.expression)
        for old_id, replacement in mapping.items()
        if isinstance(replacement, ReferenceReplacement)
    }
    leaf_cache: dict[tuple[str, tuple[str | int, ...]], Mapping[str, object] | None] = {}

    def leaf(owner: str, path: tuple[str | int, ...]) -> Mapping[str, object] | None:
        key = (owner, path)
        if key not in leaf_cache:
            block = blocks.get(owner.split(".", 1)[0])  # noqa: E501  # pragma: no mutate — equivalent: owners are "type.name" or "data.type.name", and every split variant yields a key the resource schemas either hold or, for data, never hold
            # pragma: no mutate start — equivalent: respelling "data."; a data owner has no
            # resource schema, so block is None for it anyway. The and mutant is not
            # equivalent and test_owned_resource_without_a_served_schema_keeps_its_literals
            # covers it
            leaf_cache[key] = (
                None
                if owner.startswith("data.") or block is None
                else _string_leaf(block, path)
            )
            # pragma: no mutate end
        return leaf_cache[key]

    def eligible(owner: str, path: tuple[str | int, ...], old_id: str) -> FindingReason | None:
        if leaf(owner, path) is None:
            return "ineligible_attribute"
        if target_of[old_id] == owner:
            return "reference_cycle"
        return None

    first = plan_id_migration(module, mapping, veto=eligible, owners=owners)
    edges: dict[tuple[str, str], list[tuple[str | int, ...]]] = {}
    used_lookups: dict[str, DataLookup] = {}
    for rewrite in first.rewrites:
        if rewrite.kind != "reference" or rewrite.reference_target is None:  # noqa: E501  # pragma: no mutate — equivalent: only reference rewrites carry a reference target, so either connective skips the same rows
            continue
        if rewrite.old_id in lookups:
            used_lookups[rewrite.old_id] = lookups[rewrite.old_id]
            continue
        edges.setdefault((rewrite.owner, rewrite.reference_target), []).append(
            rewrite.attribute_path
        )
    broken = _break_cycles(
        {edge: tuple(paths) for edge, paths in edges.items()},
        leaf,
        fixed=_existing_edges(module),
    )
    broken_pairs = {(edge.owner, edge.target) for edge in broken}

    def acyclic(owner: str, path: tuple[str | int, ...], old_id: str) -> FindingReason | None:
        reason = eligible(owner, path, old_id)
        if reason is None and (owner, target_of[old_id]) in broken_pairs:
            return "reference_cycle"
        return reason

    added: tuple[tuple[PurePosixPath, bytes], ...] = ()
    selected = tuple(sorted(used_lookups.values(), key=lambda item: item.address))
    if selected:
        sources = {source.relative_path: source.source for source in module.sources}
        existing = None if data_path is None else sources.get(data_path)
        if data_path is None or existing is None:
            raise ValueError("data block destination is not part of the module")
        rendered = "\n".join(
            render_data(item.data_type, item.label, dict(item.arguments)) for item in selected
        )
        added = ((data_path, existing.rstrip(b"\n") + b"\n\n" + rendered.encode()),)
        module = reindex_module(module, added)
    second = plan_id_migration(module, mapping, veto=acyclic, owners=owners)
    missing = [
        rewrite.reference_target
        for rewrite in second.rewrites
        if rewrite.kind == "reference" and rewrite.target_exists is not True
    ]
    if missing:
        raise ValueError(f"reference target {missing[0]} is not in the module")
    candidates = dict(added)
    candidates.update(second.candidates)
    findings = tuple(
        replace(finding, reason="no_data_source")
        if finding.reason == "unmapped_object_id" and finding.value in targets.unresolvable
        else finding
        for finding in second.findings
    )
    return ReferencePlan(
        second,
        tuple(sorted(candidates.items())),
        selected,
        broken,
        findings,
    )


_REFERENCE_FINDINGS: dict[FindingReason, tuple[str, str]] = {
    "unmapped_object_id": ("unmapped_object_id", "object id matches no enumerated object"),
    "no_data_source": ("unresolvable_object_id", "object id has no provider lookup"),
    "reference_cycle": (
        "reference_cycle_broken",
        "reference cycle keeps an object id literal",
    ),
    "ineligible_attribute": (
        "ineligible_object_id",
        "object id attribute cannot hold a reference",
    ),
}


def reference_item(finding: IdFinding) -> OutcomeItem:
    """Report one literal id a reference plan kept, as a non-blocking outcome item."""
    reason = _REFERENCE_FINDINGS.get(finding.reason)
    if reason is None:
        raise ValueError(f"unexpected literal id finding: {finding.reason}")
    return OutcomeItem(
        reason[0],
        "warning",
        finding.owner,
        reason[1],
        attribute_paths=(finding.attribute_path,),
    )


def _existing_edges(module: ModuleIndex) -> frozenset[tuple[str, str]]:
    """The resource-to-resource references the module already holds.

    A rewrite that adds the reverse of one of these closes a cycle as surely
    as two new references do. Re-keying a module that generate wrote is the
    common case: the zone already names its network, and the network's
    literal zone id was kept literal to break exactly that cycle.
    """
    blocks: dict[PurePosixPath, list[tuple[ByteSpan, str]]] = {}
    for resource in module.resources:
        if resource.block is not None:
            blocks.setdefault(resource.source_path, []).append(
                (resource.block.whole, resource.address)
            )
    edges: set[tuple[str, str]] = set()
    # An import's `to` sits outside every resource block, and a JSON source
    # has no spans and no native blocks, so neither yields an owner.
    for reference in module.references:
        expression = reference.expression
        if expression is None:
            continue
        for span, owner in blocks.get(reference.source_path, ()):
            if _within(expression, span):
                edges.add((owner, _target_address(reference.target_address)))
    return frozenset(edges)


def _break_cycles(
    edges: Mapping[tuple[str, str], tuple[tuple[str | int, ...], ...]],
    leaf: _LeafLookup,
    fixed: frozenset[tuple[str, str]] = frozenset(),
) -> tuple[BrokenEdge, ...]:
    """Remove edges until the reference graph is acyclic, weakest claim first.

    An edge's claim on the relationship is weakest when the manifest calls its
    attribute a backlink, then when the provider marks it optional and
    computed, then optional, then required. Ties fall to the address order so
    the same module always breaks the same edge. *fixed* edges are references
    the module already holds: they close cycles but are never broken.
    """
    remaining = dict(edges)
    broken: list[BrokenEdge] = []
    while True:
        graph = {**dict.fromkeys(fixed), **remaining}
        cyclic = [edge for edge in sorted(remaining) if _reaches(graph, edge[1], edge[0])]
        if not cyclic:
            return tuple(broken)
        owner, target = min(cyclic, key=lambda edge: (_claim(edge, remaining[edge], leaf), edge))
        broken.append(BrokenEdge(owner, target, remaining.pop((owner, target))))


def _claim(
    edge: tuple[str, str],
    paths: tuple[tuple[str | int, ...], ...],
    leaf: _LeafLookup,
) -> int:
    owner = edge[0]
    backlinks = _backlinks(owner.split(".", 1)[0])  # noqa: E501  # pragma: no mutate — equivalent: edge owners are always a resource "type.name", so every split variant yields the type
    if all(path and path[0] in backlinks for path in paths):
        return -1  # noqa: E501  # pragma: no mutate — equivalent: only the order of claims matters, and -2 is still the weakest
    strongest = 0
    for path in paths:
        attribute = leaf(owner, path)
        if attribute is None:
            continue
        if attribute.get("required"):
            strongest = max(strongest, 2)  # noqa: E501  # pragma: no mutate — equivalent: only the order of claims matters, and 3 is still the strongest
        elif not attribute.get("computed"):
            strongest = max(strongest, 1)
    return strongest


def _backlinks(resource_type: str) -> frozenset[str]:
    try:
        return frozenset(spec_for_type(resource_type).reference_backlinks)
    except KeyError:
        return frozenset()


def _reaches(
    edges: Mapping[tuple[str, str], object], start: str, goal: str
) -> bool:
    adjacency: dict[str, list[str]] = {}
    for owner, target in edges:
        adjacency.setdefault(owner, []).append(target)
    seen = {start}
    frontier = [start]
    while frontier:
        node = frontier.pop()
        if node == goal:
            return True
        for following in adjacency.get(node, ()):
            if following not in seen:
                seen.add(following)
                frontier.append(following)
    return False


def _target_address(expression: str) -> str:
    parts = expression.split(".")
    return ".".join(parts[:3] if parts[0] == "data" else parts[:2])  # noqa: E501  # pragma: no mutate — equivalent: every data reference is a lookup, which neither the cycle veto nor the edge graph reads; this also hides testing parts[1], which test_self_reference_stays_literal covers with a resource named "data"


def _data_type(
    obj: ControllerObject, data_schemas: Mapping[str, FrozenObject]
) -> str | None:
    # The endpoint decides which data source can read the object; one served
    # data source that looks up by name alone is the only unambiguous choice.
    candidates = [
        resource_type
        for resource_type in obj.resource_types
        if resource_type in data_schemas
        and _lookup_argument(data_schemas[resource_type]) == _LOOKUP_ARGUMENT
    ]
    return candidates[0] if len(candidates) == 1 else None


def _arguments(schema: FrozenObject) -> dict[str, Mapping[str, object]]:
    attributes = _block(schema).get("attributes", {})
    assert isinstance(attributes, Mapping)
    return {
        name: attribute
        for name, attribute in attributes.items()
        if isinstance(attribute, Mapping)
        and (attribute.get("required") or attribute.get("optional"))
    }


def _lookup_argument(schema: FrozenObject) -> str | None:
    arguments = {
        name: attribute
        for name, attribute in _arguments(schema).items()
        if name not in _IGNORED_ARGUMENTS
    }
    required = {name for name, attribute in arguments.items() if attribute.get("required")}
    if required == {_LOOKUP_ARGUMENT} or (not required and _LOOKUP_ARGUMENT in arguments):
        return _LOOKUP_ARGUMENT
    return None


def _block(schema: FrozenObject) -> Mapping[str, object]:
    block = _thaw(schema).get("block", {})  # noqa: E501  # pragma: no mutate — equivalent: tofu_json rejects a resource or data source schema without a block
    assert isinstance(block, Mapping)
    return block


def _string_leaf(
    block: Mapping[str, object], path: tuple[str | int, ...]
) -> Mapping[str, object] | None:
    """Return the writable, non-sensitive string attribute at *path*, if any.

    The path is the id migration planner's: nested block names, then the
    attribute name, then the position inside its value. Only a string, or one
    element of a list or set of strings, can become a reference; anything
    computed-only or sensitive never belongs in generated config at all.
    """
    if not path or not isinstance(path[0], str):
        return None
    name, rest = path[0], path[1:]
    attributes = block.get("attributes", {})
    block_types = block.get("block_types", {})
    assert isinstance(attributes, Mapping) and isinstance(block_types, Mapping)  # noqa: E501  # pragma: no mutate — equivalent: the assert restates the block shape tofu_json has already validated
    attribute = attributes.get(name)
    if attribute is None:
        nested_block = block_types.get(name)
        if not isinstance(nested_block, Mapping) or nested_block.get("nesting_mode") == "map":
            return None
        inner = nested_block.get("block")
        return _string_leaf(inner, rest) if isinstance(inner, Mapping) else None
    if (
        not isinstance(attribute, Mapping)
        or attribute.get("sensitive")
        or not (attribute.get("required") or attribute.get("optional"))
    ):
        return None
    nested = attribute.get("nested_type")
    if isinstance(nested, Mapping):
        mode = nested.get("nesting_mode")
        if mode in {"list", "set", "map"}:
            if not rest or not isinstance(rest[0], int if mode != "map" else str):
                return None
            rest = rest[1:]
        return _string_leaf({"attributes": nested.get("attributes", {})}, rest)  # noqa: E501  # pragma: no mutate — equivalent: tofu_json rejects a nested_type without attributes
    return attribute if _is_string_value(attribute.get("type"), rest) else None


def _is_string_value(value_type: object, rest: tuple[str | int, ...]) -> bool:
    if value_type == "string":
        return not rest
    if not isinstance(value_type, list) or len(value_type) < 2 or not rest:  # noqa: E501  # pragma: no mutate — equivalent: tofu_json only admits string type names and two-or-more element type lists, and a short type name falls through to the final return False either way
        return False
    kind, element = value_type[0], value_type[1]
    if kind in {"list", "set"} and isinstance(rest[0], int):
        return _is_string_value(element, rest[1:])
    if kind == "object" and isinstance(element, Mapping) and isinstance(rest[0], str):  # noqa: E501  # pragma: no mutate — equivalent: tofu_json only pairs object with a mapping, and an int path part is never a key of one; this also hides the or-joined str test, which test_string_leaf_needs_the_exact_depth_and_an_indexable_collection covers
        return rest[0] in element and _is_string_value(element[rest[0]], rest[1:])
    return False


def _thaw(value: FrozenObject) -> dict[str, object]:
    return {key: _thaw_value(item) for key, item in value.items}


def _thaw_value(value: FrozenValue) -> object:
    if isinstance(value, FrozenObject):
        return _thaw(value)
    if isinstance(value, tuple):
        return [_thaw_value(item) for item in value]
    return value

