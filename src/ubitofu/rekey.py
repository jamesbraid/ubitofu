# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Follow a controller re-key, such as Network 11 moving object ids to UUIDs.

After the upgrade the old ids sit in three places: state, committed import
blocks, and literal references in committed HCL. The provider re-homes every
object it can find uniquely under its new id, which a refreshed plan reports as
drift whose ``id`` changed. An object it cannot re-home it refuses with a
stale-id diagnostic, and an object the controller deleted and recreated simply
vanishes from the refresh. Those two are matched to one enumerated controller
object by natural key, and only a match that is unique on both sides counts.

ubitofu never writes state. It rewrites HCL so each mapped id becomes a
reference to its own resource and each import block takes the new id, then
names the state commands the operator runs.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal, TypeAlias

from .controller import Controller
from .controller_projection import build_controller_snapshot
from .enumerator import enumerate_controller
from .errors import TofuExecutionError
from .id_migration import (
    IdFinding,
    IdMigrationPlan,
    IdRewrite,
    LiteralReplacement,
    ReferenceReplacement,
    _block_addresses,
    is_object_id,
    plan_id_migration,
)
from .manifest import spec_for_type
from .module_index import ModuleIndex, index_effective_module, reindex_module
from .outcomes import (
    CommandOutcome,
    OutcomeItem,
    _render_attribute_path,
    digest_active_source,
)
from .reconcile_model import (
    ControllerObject,
    ControllerRecord,
    OpenTofuAddress,
    PlanDocument,
    ProviderSchema,
    StateDocument,
    parse_opentofu_address,
)
from .references import _OBJECT_ID_RULES, ReferenceTargets, plan_references
from .tofu_json import (
    PlanDiagnostic,
    parse_plan_document,
    parse_provider_schema,
    parse_pulled_state,
)
from .tofu_runner import TofuRunner
from .values import FrozenObject, FrozenValue, freeze_value

# The provider's error for an id the controller no longer resolves and which
# it cannot re-home to exactly one object.
STALE_ID_SUMMARY = "Stale Pre-Network-11 ID"
_POLICY = "unifi_firewall_policy"
_ZONE = "unifi_firewall_zone"
# A policy name is only unique within its zone pair, and the controller orders
# policies by index, so the four together name one policy. The zone ids are
# compared after the old ones are mapped to the zones' new ids.
_POLICY_KEY: tuple[tuple[str, ...], ...] = (
    ("name",),
    ("source", "zone_id"),
    ("destination", "zone_id"),
    ("index",),
)
_ZONE_PATHS = frozenset({("source", "zone_id"), ("destination", "zone_id")})

MappingSource: TypeAlias = Literal["drift", "data_source", "natural_key"]
RefusalOrigin: TypeAlias = Literal["refused", "vanished"]
RefusalStatus: TypeAlias = Literal[
    "matched", "no_candidate", "ambiguous", "incomplete_key", "unmapped_zone"
]


@dataclass(frozen=True)
class IdMapping:
    """One address whose controller object now has a different id."""

    address: str
    old_id: str
    new_id: str
    source: MappingSource


@dataclass(frozen=True)
class Refusal:
    """An address the provider refused or lost, and what matching found for it.

    ``import_id`` is the matched object's whole import id, which differs from
    its object id for composite ids such as a WireGuard peer's.
    """

    address: str
    origin: RefusalOrigin
    old_id: str | None
    status: RefusalStatus
    import_id: str | None = None


@dataclass(frozen=True)
class RekeyRewrite:
    """One planned rewrite, and why a mapped id stays literal where it does."""

    rewrite: IdRewrite
    reason: str | None = None


@dataclass(frozen=True)
class RekeyInputs:
    """Every fact one migration reads, collected before any planning."""

    module: ModuleIndex
    state: StateDocument
    plan: PlanDocument
    refused: tuple[str, ...]
    records: tuple[ControllerRecord, ...]
    objects: tuple[ControllerObject, ...]
    schema: ProviderSchema
    controller_digest: str


@dataclass(frozen=True)
class RekeyPreview:
    """The migration ubitofu would make, and what is left to the operator."""

    inputs: RekeyInputs
    mappings: tuple[IdMapping, ...]
    refusals: tuple[Refusal, ...]
    deferred: tuple[str, ...]
    rewrites: tuple[RekeyRewrite, ...]
    left: tuple[IdFinding, ...]
    migration: IdMigrationPlan | None
    invalid: bool = False

    @property
    def blocked(self) -> bool:
        return (
            self.invalid
            or any(_refusal_blocks(refusal) for refusal in self.refusals)
            or any(finding.reason == "json_source_read_only" for finding in self.left)
        )

    @property
    def candidates(self) -> tuple[tuple[PurePosixPath, bytes], ...]:
        return () if self.migration is None else self.migration.candidates

    @property
    def steps(self) -> tuple[tuple[str, ...], ...]:
        """The state commands that finish the migration, in order."""
        if self.blocked or not self.mappings:
            return ()
        matched = [refusal for refusal in self.refusals if refusal.status == "matched"]
        steps: list[tuple[str, ...]] = [
            ("tofu", "state", "rm", refusal.address) for refusal in matched
        ]
        steps.extend(
            ("tofu", "import", refusal.address, str(refusal.import_id)) for refusal in matched
        )
        steps.append(("tofu", "apply", "-refresh-only"))
        steps.append(("tofu", "plan"))
        return tuple(steps)


def collect_rekey_inputs(
    *, controller: Controller, runner: TofuRunner, workdir: Path
) -> RekeyInputs:
    """Read state, one refreshed plan, the schema and the controller, writing nothing.

    A plan the provider stops with stale-id errors is planned again around the
    refused addresses, so the objects it could re-home still report their
    drift.
    """
    plan_path = runner.plan_path
    if plan_path is None:
        raise ValueError("id migration plan path is not runtime-owned")
    module = index_effective_module(workdir=workdir)
    # Raw state, because the provider that wrote it may be older than the
    # one installed, and rendering state through the new provider's schemas
    # fails until a plan or apply upgrades it. A refused object is never
    # upgraded, and its stored values are the ones its natural key needs.
    state = parse_pulled_state(runner.pull_state())
    exit_code, diagnostics = runner.plan_diagnostics(out=plan_path)
    refused: tuple[str, ...] = ()
    if exit_code == 1:
        refused = refused_addresses(diagnostics)
        if os.path.lexists(plan_path):
            plan_path.unlink()
        exit_code, _ = runner.plan_diagnostics(out=plan_path, exclude=refused)
        if exit_code == 1:
            raise TofuExecutionError("plan", 1, "plan reported errors")
    plan = parse_plan_document(runner.show_json(plan_path))
    schema = parse_provider_schema(runner.providers_schema())
    enumeration = enumerate_controller(controller, capture_records=True)
    snapshot = build_controller_snapshot(
        records=tuple(
            (record.resource_type, record.import_id, _thaw_object(record.raw))
            for record in enumeration.records
        ),
        covered_resource_types=tuple(enumeration.covered_resource_types),
    )
    return RekeyInputs(
        module,
        state,
        plan,
        refused,
        snapshot.records,
        tuple(enumeration.objects),
        schema,
        snapshot.canonical_sha256,
    )


def refused_addresses(diagnostics: tuple[PlanDiagnostic, ...]) -> tuple[str, ...]:
    """Name every address a failed plan refused, or fail if anything else broke it."""
    refused: set[str] = set()
    for diagnostic in diagnostics:
        if diagnostic.summary != STALE_ID_SUMMARY or diagnostic.address is None:
            raise TofuExecutionError("plan", 1, "plan reported errors")
        refused.add(diagnostic.address)
    if not refused:
        raise TofuExecutionError("plan", 1, "plan reported errors")
    return tuple(sorted(refused))


def plan_rekey(inputs: RekeyInputs) -> RekeyPreview:
    """Map every changed id and plan the HCL rewrite without any I/O."""
    rehomed = _rehomed(inputs)
    refusals, matched = _match_refusals(inputs, rehomed)
    mappings = tuple(sorted((*rehomed, *matched), key=lambda item: item.address))
    deferred = _deferred(inputs)
    new_ids: dict[str, set[str]] = {}
    for mapping in mappings:
        new_ids.setdefault(mapping.old_id, set()).add(mapping.new_id)
    try:
        if any(len(ids) > 1 for ids in new_ids.values()):
            raise ValueError("one old id maps to two new ids")  # noqa: E501  # pragma: no mutate — equivalent: the message is never read, the except below turns every ValueError into an invalid preview
        rewrites, left, migration = _plan_rewrites(inputs, mappings)
    except ValueError:
        return RekeyPreview(inputs, mappings, refusals, deferred, (), (), None, invalid=True)
    return RekeyPreview(inputs, mappings, refusals, deferred, rewrites, left, migration)


def rekey_outcome(preview: RekeyPreview, *, written: bool) -> CommandOutcome:
    """Build the receipt: mappings, rewrites, findings and the operator's steps."""
    items = [
        OutcomeItem(
            "object_id_matched" if mapping.source == "natural_key" else "object_id_rehomed",
            "warning" if mapping.source == "natural_key" else "info",
            mapping.address,
            "object must be re-imported under its new id"
            if mapping.source == "natural_key"
            else "provider re-homed the object id",
        )
        for mapping in preview.mappings
    ]
    for refusal in preview.refusals:
        if refusal.status == "matched":
            continue
        if _refusal_blocks(refusal):
            items.append(
                OutcomeItem(
                    "controller_id_change_ambiguous",
                    "blocking",
                    refusal.address,
                    "controller id change cannot be matched uniquely",
                )
            )
        else:
            items.append(
                OutcomeItem(
                    "object_id_vanished",
                    "warning",
                    refusal.address,
                    "object vanished and nothing replaces it",
                )
            )
    items.extend(
        OutcomeItem(
            "object_id_deferred",
            "warning",
            address,
            "object was not planned around a refused object",
        )
        for address in preview.deferred
    )
    for finding in preview.left:
        source_path = finding.source_path.as_posix()
        if finding.reason == "json_source_read_only":
            items.append(
                OutcomeItem(
                    "json_source_read_only",
                    "blocking",
                    _public_address(finding.owner),
                    "JSON source is read only",
                    source_path,
                )
            )
        else:
            items.append(
                OutcomeItem(
                    "object_id_left_literal",
                    "warning",
                    _public_address(finding.owner),
                    "object id left literal",
                    source_path,
                )
            )
    if preview.blocked:
        items.append(OutcomeItem("rekey_blocked", "blocking", None, "id migration blocked"))
    if not items:
        items.append(OutcomeItem("no_change", "info", None, "no managed change"))
    candidates = preview.candidates
    active_sources = tuple(
        (source.relative_path, source.source)
        for source in preview.inputs.module.sources
        if source.active
    )
    return CommandOutcome(
        command="rekey",
        changed=bool(candidates),
        blocked=preview.blocked,
        summary="id migration complete",
        items=tuple(items),
        input_digests=(
            ("active_source", digest_active_source(active_sources)),
            ("controller", preview.inputs.controller_digest),
        ),
        payload=freeze_value(
            {
                "changed_paths": [path.as_posix() for path, _ in candidates],
                "candidate_digests": [
                    [path.as_posix(), hashlib.sha256(content).hexdigest()]
                    for path, content in candidates
                ],
                "mappings": [
                    {
                        "address": mapping.address,
                        "old_id": mapping.old_id,
                        "new_id": mapping.new_id,
                        "source": mapping.source,
                    }
                    for mapping in preview.mappings
                ],
                "refused": [
                    {
                        "address": refusal.address,
                        "origin": refusal.origin,
                        "old_id": refusal.old_id,
                        "status": refusal.status,
                        "import_id": refusal.import_id,
                    }
                    for refusal in preview.refusals
                ],
                "rewrites": [
                    {
                        "source_path": item.rewrite.source_path.as_posix(),
                        "line": item.rewrite.line,
                        "kind": item.rewrite.kind,
                        "owner": item.rewrite.owner,
                        "old_id": item.rewrite.old_id,
                        "replacement": item.rewrite.replacement,
                        "reason": item.reason,
                    }
                    for item in preview.rewrites
                ],
                "literals": [
                    {
                        "source_path": finding.source_path.as_posix(),
                        "line": finding.line,
                        "owner": finding.owner,
                        "attribute_path": _render_attribute_path(finding.attribute_path),
                        "value": finding.value,
                        "reason": finding.reason,
                    }
                    for finding in preview.left
                ],
                "deferred": list(preview.deferred),
                "steps": [list(step) for step in preview.steps],
                "written": written,
            }
        ),
    )


def _rehomed(inputs: RekeyInputs) -> list[IdMapping]:
    # A managed object's previous id is the drift entry's before. A data
    # source has no drift, so its previous id is what state recorded.
    previous = dict(inputs.plan.previous_run_state.resources)
    recorded = dict(inputs.state.resources)
    found: list[IdMapping] = []
    for address, value in inputs.plan.refreshed_state.resources:
        managed = address.mode == "managed"
        old_id = _object_id((previous if managed else recorded).get(address))
        new_id = _object_id(value)
        if (
            old_id is not None
            and new_id is not None
            and old_id != new_id
            and _rekeyable(address.resource_type)
        ):
            found.append(
                IdMapping(address.absolute, old_id, new_id, "drift" if managed else "data_source")
            )
    return found


def _match_refusals(
    inputs: RekeyInputs, rehomed: list[IdMapping]
) -> tuple[tuple[Refusal, ...], tuple[IdMapping, ...]]:
    """Pair each refused or vanished address with one enumerated object by natural key.

    Zones are matched before policies, whose key names the zones' new ids.
    Every record already held by an address, under its old id or a new one,
    is out of the running.
    """
    recorded = dict(inputs.state.resources)
    refreshed = dict(inputs.plan.refreshed_state.resources)
    pending: list[tuple[OpenTofuAddress, RefusalOrigin, FrozenObject | None]] = []
    for absolute in inputs.refused:
        address = parse_opentofu_address(absolute)
        pending.append((address, "refused", recorded.get(address)))
    pending.extend(
        (address, "vanished", value)
        for address, value in inputs.plan.previous_run_state.resources
        if address.mode == "managed"
        and address not in refreshed
        and _rekeyable(address.resource_type)
    )
    claimed = {object_id for value in refreshed.values() if (object_id := _object_id(value))}
    claimed.update(mapping.new_id for mapping in rehomed)
    zone_ids = {item.object_id for item in inputs.objects if _ZONE in item.resource_types}
    zones = {
        mapping.old_id: mapping.new_id
        for mapping in rehomed
        if parse_opentofu_address(mapping.address).resource_type == _ZONE
    }
    refusals: list[Refusal] = []
    matched: list[IdMapping] = []
    for policies in (False, True):
        group = [item for item in pending if (item[0].resource_type == _POLICY) is policies]
        keyed: dict[tuple[str, tuple[FrozenValue, ...]], list[tuple[str, RefusalOrigin, str]]] = {}
        for address, origin, value in group:
            old_id = _object_id(value)
            if old_id is None:
                refusals.append(Refusal(address.absolute, origin, None, "incomplete_key"))
                continue
            key = _state_key(address.resource_type, value, zones, zone_ids)
            if isinstance(key, str):
                refusals.append(Refusal(address.absolute, origin, old_id, key))
                continue
            keyed.setdefault((address.resource_type, key), []).append(
                (address.absolute, origin, old_id)
            )
        candidates: dict[tuple[str, tuple[FrozenValue, ...]], list[ControllerRecord]] = {}
        for record in inputs.records:
            object_id = record.import_id.split(":")[-1]
            if object_id in claimed or not is_object_id(object_id):
                continue
            record_key = _record_key(record)
            if record_key is not None:
                candidates.setdefault((record.resource_type, record_key), []).append(record)
        # One record has one key, so no two keys compete for it and the order
        # of this loop cannot change a match.
        for type_and_key, items in keyed.items():
            choices = candidates.get(type_and_key, [])
            if len(items) == 1 and len(choices) == 1:
                absolute, origin, old_id = items[0]
                record = choices[0]
                new_id = record.import_id.split(":")[-1]
                refusals.append(Refusal(absolute, origin, old_id, "matched", record.import_id))
                matched.append(IdMapping(absolute, old_id, new_id, "natural_key"))
                if type_and_key[0] == _ZONE:
                    zones[old_id] = new_id
                continue
            unmatched: RefusalStatus = "ambiguous" if choices else "no_candidate"
            refusals.extend(
                Refusal(absolute, origin, old_id, unmatched) for absolute, origin, old_id in items
            )
    return tuple(sorted(refusals, key=lambda item: item.address)), tuple(matched)


def _state_key(
    resource_type: str,
    value: FrozenObject | None,
    zones: dict[str, str],
    zone_ids: set[str],
) -> tuple[FrozenValue, ...] | RefusalStatus:
    """The natural key state holds for one object, or why it has none."""
    paths = _key_paths(resource_type)
    if paths is None:
        return "incomplete_key"
    key: list[FrozenValue] = []
    for path in paths:
        item = _path_value(value, path)
        if path in _ZONE_PATHS and isinstance(item, str):
            # A zone the re-key left alone keeps its id.
            translated = zones.get(item, item if item in zone_ids else None)
            if translated is None:
                return "unmapped_zone"
            item = translated
        key.append(item)
    return tuple(key) if _complete(key) else "incomplete_key"


def _record_key(record: ControllerRecord) -> tuple[FrozenValue, ...] | None:
    paths = _key_paths(record.resource_type)
    if paths is None:
        return None
    key = [_path_value(record.raw, path) for path in paths]
    return tuple(key) if _complete(key) else None


def _key_paths(resource_type: str) -> tuple[tuple[str, ...], ...] | None:
    if resource_type == _POLICY:
        return _POLICY_KEY
    try:
        natural_key = spec_for_type(resource_type).natural_key
    except KeyError:
        return None
    return None if natural_key is None else tuple((name,) for name in natural_key.attributes)


def _path_value(value: FrozenObject | None, path: tuple[str, ...]) -> FrozenValue:
    item: FrozenValue = value
    for name in path:
        if not isinstance(item, FrozenObject):
            return None
        item = dict(item.items).get(name)
    return item


def _complete(key: list[FrozenValue]) -> bool:
    return all(item is not None and item != "" for item in key)


def _deferred(inputs: RekeyInputs) -> tuple[str, ...]:
    # Planning around a refused address also skips everything that depends on
    # it. Those keep their old values in prior_state, unrefreshed, and only
    # their missing resource change gives them away.
    planned = {change.address for change in inputs.plan.changes}
    refused = set(inputs.refused)
    return tuple(
        sorted(
            address.absolute
            for address, _ in inputs.state.resources
            if address.mode == "managed"
            and address not in planned
            and address.absolute not in refused
        )
    )


def _plan_rewrites(
    inputs: RekeyInputs, mappings: tuple[IdMapping, ...]
) -> tuple[tuple[RekeyRewrite, ...], tuple[IdFinding, ...], IdMigrationPlan]:
    """Turn mapped ids into references, then rewrite what must stay literal.

    References follow generation's rules: the served schema decides which
    attributes can hold one, and the weakest edge of a cycle stays literal.
    Every mapped id left after that still gets its new value.
    """
    module = inputs.module
    blocks = _block_addresses(module)
    references = {
        mapping.old_id: ReferenceReplacement(f"{mapping.address}.id", import_id=mapping.new_id)
        for mapping in mappings
        if mapping.address in blocks
    }
    first = plan_references(
        module=module,
        targets=ReferenceTargets(tuple(sorted(references.items())), (), frozenset()),
        schema=inputs.schema,
        owners=None,
        data_path=None,
    )
    second = plan_id_migration(
        reindex_module(module, first.candidates),
        {mapping.old_id: LiteralReplacement(mapping.new_id) for mapping in mappings},
    )
    kept = {
        (finding.source_path, finding.owner, finding.attribute_path, finding.value): finding.reason
        for finding in first.findings
        if finding.value in references
    }
    rewrites = [RekeyRewrite(rewrite) for rewrite in first.plan.rewrites]
    rewrites.extend(
        RekeyRewrite(
            rewrite,
            None
            if rewrite.kind == "import_id"
            else kept.get(
                (rewrite.source_path, rewrite.owner, rewrite.attribute_path, rewrite.old_id),
                "not_referenceable",
            ),
        )
        for rewrite in second.rewrites
    )
    current = {item.object_id for item in inputs.objects}
    current.update(
        part for record in inputs.records for part in record.import_id.split(":")
    )
    current.update(
        object_id
        for _, value in inputs.plan.refreshed_state.resources
        if (object_id := _object_id(value))
    )
    current.update(mapping.new_id for mapping in mappings)
    old_ids = {mapping.old_id for mapping in mappings}
    # An unmapped id the controller still knows is a live literal, not a
    # stale one, so only ids nothing knows any more are worth reporting.
    left = tuple(
        finding
        for finding in second.findings
        if finding.value in old_ids or finding.value not in current
    )
    candidates = dict(first.candidates)
    candidates.update(second.candidates)
    migration = IdMigrationPlan(
        module=module,
        rewrites=tuple(item.rewrite for item in rewrites),
        findings=left,
        not_found=(),
        candidates=tuple(sorted(candidates.items())),
    )
    # The two passes index different bytes, but neither moves a line.
    ordered = sorted(
        rewrites,
        key=lambda item: (item.rewrite.source_path, item.rewrite.line, item.rewrite.old_id),
    )
    return tuple(ordered), left, migration


def _refusal_blocks(refusal: Refusal) -> bool:
    # A vanished object with no replacement may just be a deletion, which
    # reconcile handles; a refused one stops every plan until it is resolved.
    if refusal.status == "matched":
        return False
    return refusal.origin == "refused" or refusal.status != "no_candidate"


def _object_id(value: FrozenObject | None) -> str | None:
    if value is None:
        return None
    raw = dict(value.items).get("id")
    return raw if isinstance(raw, str) and is_object_id(raw) else None


def _rekeyable(resource_type: str) -> bool:
    try:
        return spec_for_type(resource_type).id_rule in _OBJECT_ID_RULES
    except KeyError:
        return False


def _public_address(owner: str) -> str | None:
    try:
        parse_opentofu_address(owner)
    except ValueError:
        return None
    return owner


def _thaw_object(value: FrozenObject) -> dict[str, object]:
    return {key: _thaw(item) for key, item in value.items}


def _thaw(value: FrozenValue) -> object:
    if isinstance(value, FrozenObject):
        return _thaw_object(value)
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value
