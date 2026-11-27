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

Objects the module does not manage, such as the built-in firewall zones, move
too, and nothing in state says where. Every object whose old and new values
are both known teaches those moves instead: an id-shaped reference attribute
that held one id before the re-key and another after it pairs the two. A
refused policy whose zones nobody manages matches on what it has left, its
name and index, and the zones it held then teach their new ids to the next
policy. Learning repeats until nothing new is learned, and an id learned two
ways is a conflict that blocks, never a choice.

ubitofu never writes state. It rewrites HCL so each mapped id becomes a
reference to its own resource and each import block takes the new id, then
names the state commands the operator runs.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Literal, TypeAlias, cast

from .controller import Controller
from .controller_projection import build_controller_snapshot
from .enumerator import enumerate_controller
from .errors import TofuExecutionError
from .id_migration import (
    IdFinding,
    IdMigrationPlan,
    IdReplacement,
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
from .references import (
    _OBJECT_ID_RULES,
    ReferenceTargets,
    _block,
    _string_leaf,
    plan_references,
    reference_targets,
)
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

MappingSource: TypeAlias = Literal["drift", "data_source", "natural_key"]
RefusalOrigin: TypeAlias = Literal["refused", "vanished"]
RefusalStatus: TypeAlias = Literal[
    "matched",
    "no_candidate",
    "ambiguous",
    "incomplete_key",
    "unmapped_zone",
    "unmapped_server",
]

_POLICY = "unifi_firewall_policy"
_PEER = "unifi_wireguard_peer"
# A key component is a plain value, an id that moved with the re-key and is
# compared after mapping, or, for a WireGuard peer, the server its import id
# names first.
_Component: TypeAlias = tuple[Literal["value", "id", "parent"], tuple[str, ...]]
# A policy name is only unique within its zone pair, and the controller orders
# policies by index, so the four together name one policy.
_POLICY_KEY: tuple[_Component, ...] = (
    ("value", ("name",)),
    ("id", ("source", "zone_id")),
    ("id", ("destination", "zone_id")),
    ("value", ("index",)),
)
# WireGuard keeps a public key unique per server, so the server's new id and
# the key name one peer, as the provider's own re-home matches it. A peer
# stored without a key falls back to its name.
_PEER_SERVER: _Component = ("parent", ("network_id",))
_PEER_FALLBACK: _Component = ("value", ("name",))
# What a refusal is when a key component maps nowhere and the rest of its key
# does not single out one object.
_UNMAPPED: dict[str, RefusalStatus] = {_POLICY: "unmapped_zone", _PEER: "unmapped_server"}


class _Unknown:
    """A key component whose old id nothing maps yet, which any value matches."""


_UNKNOWN = _Unknown()
_KeyValue: TypeAlias = FrozenValue | _Unknown
_Key: TypeAlias = tuple[tuple[_Component, _KeyValue], ...]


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
class LearnedId:
    """An id no address owns, learned from one attribute that held it.

    ``address`` held ``old_id`` at ``attribute_path`` before the re-key and
    holds ``new_id`` there now. ``conflict`` marks a pair another attribute or
    mapping contradicts, with a different new id for the old one or a
    different old id for the new one.
    """

    address: str
    attribute_path: tuple[str | int, ...]
    old_id: str
    new_id: str
    conflict: bool = False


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
    learned: tuple[LearnedId, ...] = ()

    @property
    def blocked(self) -> bool:
        return (
            self.invalid
            or any(_refusal_blocks(refusal) for refusal in self.refusals)
            or any(row.conflict for row in self.learned)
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
    """Map every changed id and plan the HCL rewrite without any I/O.

    Matching and learning feed each other: a match teaches the ids its
    object's attributes moved to, and those ids complete the keys of other
    refused objects. Both run again until the known ids stop growing, which
    they must, since every round only adds pairs drawn from finite inputs.
    """
    rehomed = _rehomed(inputs)
    live = _live_ids(inputs)
    blocks = {resource_type: _block(value) for resource_type, value in inputs.schema.resources}
    evidence = {(mapping.old_id, mapping.new_id) for mapping in rehomed}
    rows: set[LearnedId] = set()
    while True:
        known = _unambiguous(evidence)
        refusals, matched = _match_refusals(inputs, rehomed, known, live)
        known = _unambiguous(evidence | {(item.old_id, item.new_id) for item in matched})
        rows.update(_learn(inputs, refusals, blocks, known, live))
        grown = evidence | {(item.old_id, item.new_id) for item in matched}
        grown.update((row.old_id, row.new_id) for row in rows)
        if grown == evidence:
            break
        evidence = grown
    mappings = tuple(sorted((*rehomed, *matched), key=lambda item: item.address))
    learned = _check_learned(mappings, rows)
    deferred = _deferred(inputs)
    new_ids: dict[str, set[str]] = {}
    for mapping in mappings:
        new_ids.setdefault(mapping.old_id, set()).add(mapping.new_id)
    try:
        if any(len(ids) > 1 for ids in new_ids.values()):
            raise ValueError("one old id maps to two new ids")  # noqa: E501  # pragma: no mutate — equivalent: the message is never read, the except below turns every ValueError into an invalid preview
        rewrites, left, migration = _plan_rewrites(inputs, mappings, learned)
    except ValueError:
        return RekeyPreview(
            inputs, mappings, refusals, deferred, (), (), None, invalid=True, learned=learned
        )
    return RekeyPreview(
        inputs, mappings, refusals, deferred, rewrites, left, migration, learned=learned
    )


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
    items.extend(
        OutcomeItem(
            "object_id_learn_conflict" if row.conflict else "object_id_learned",
            "blocking" if row.conflict else "info",
            row.address,
            "learned object id maps two ways"
            if row.conflict
            else "object id learned from an attribute",
            attribute_paths=(row.attribute_path,),
        )
        for row in preview.learned
    )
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
                "learned": [
                    {
                        "source": f"{row.address}."
                        f"{_render_attribute_path(row.attribute_path)}",
                        "old_id": row.old_id,
                        "new_id": row.new_id,
                        "reason": "conflict" if row.conflict else None,
                    }
                    for row in preview.learned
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
    inputs: RekeyInputs,
    rehomed: list[IdMapping],
    known: dict[str, str],
    live: frozenset[str],
) -> tuple[tuple[Refusal, ...], tuple[IdMapping, ...]]:
    """Pair each refused or vanished address with one enumerated object by natural key.

    A key component that names another object, such as a policy's zone, is
    compared after mapping its old id through *known*. One nothing maps yet
    matches any value, so a policy whose zones nobody manages still matches
    on its name and index when those single out one object. Every record
    already held by an address, under its old id or a new one, is out of the
    running, and a match must be unique both ways: one record for the
    address, and no other address that could take that record.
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
    candidates = [
        record
        for record in inputs.records
        if (object_id := record.import_id.split(":")[-1]) not in claimed
        and is_object_id(object_id)
    ]
    refusals: list[Refusal] = []
    keyed: list[tuple[OpenTofuAddress, RefusalOrigin, str, _Key]] = []
    for address, origin, value in pending:
        old_id = _object_id(value)
        if old_id is None:
            refusals.append(Refusal(address.absolute, origin, None, "incomplete_key"))
            continue
        key = _state_key(address.resource_type, value, known, live)
        if isinstance(key, str):
            refusals.append(Refusal(address.absolute, origin, old_id, key))
            continue
        keyed.append((address, origin, old_id, key))
    matched: list[IdMapping] = []
    # A whole key outranks a partial one: a policy whose zones are all known
    # takes its record before a policy that could only be it for want of a
    # zone, which then chooses among what is left.
    for partial in (False, True):
        group = [item for item in keyed if _partial(item[3]) is partial]
        taken = {mapping.new_id for mapping in matched}
        choices = [
            [
                record
                for record in candidates
                if record.resource_type == address.resource_type
                and record.import_id.split(":")[-1] not in taken
                and _agrees(key, record)
            ]
            for address, _, _, key in group
        ]
        claimants: dict[str, int] = {}
        for records in choices:
            for record in records:
                claimants[record.import_id] = claimants.get(record.import_id, 0) + 1
        for (address, origin, old_id, _), records in zip(group, choices, strict=True):  # noqa: E501  # pragma: no mutate — equivalent: choices is built from group one for one, so the lengths always agree
            if len(records) == 1 and claimants[records[0].import_id] == 1:
                record = records[0]
                refusals.append(
                    Refusal(address.absolute, origin, old_id, "matched", record.import_id)
                )
                matched.append(
                    IdMapping(
                        address.absolute, old_id, record.import_id.split(":")[-1], "natural_key"
                    )
                )
                continue
            status: RefusalStatus
            if partial:
                status = _UNMAPPED[address.resource_type]
            else:
                status = "ambiguous" if records else "no_candidate"
            refusals.append(Refusal(address.absolute, origin, old_id, status))
    return tuple(sorted(refusals, key=lambda item: item.address)), tuple(matched)


def _partial(key: _Key) -> bool:
    return any(value is _UNKNOWN for _, value in key)


def _state_key(
    resource_type: str,
    value: FrozenObject | None,
    known: dict[str, str],
    live: frozenset[str],
) -> _Key | RefusalStatus:
    """The natural key state holds for one object, or why it has none."""
    components = _key_components(resource_type, value)
    if components is None:
        return "incomplete_key"
    key: list[tuple[_Component, _KeyValue]] = []
    for component in components:
        kind, path = component
        item = _path_value(value, path)
        if not _complete([item]):
            return "incomplete_key"
        if kind == "value":
            key.append((component, item))
        elif not isinstance(item, str):
            return "incomplete_key"
        else:
            # An id the re-key left alone keeps it.
            key.append((component, known.get(item, item if item in live else _UNKNOWN)))
    return tuple(key)


def _agrees(key: _Key, record: ControllerRecord) -> bool:
    for (kind, path), value in key:
        if value is _UNKNOWN:
            continue
        if kind == "parent":
            parts = record.import_id.split(":")
            found: FrozenValue = parts[0] if len(parts) > 1 else None
        else:
            found = _path_value(record.raw, path)
        if found != value:
            return False
    return True


def _key_components(
    resource_type: str, value: FrozenObject | None
) -> tuple[_Component, ...] | None:
    if resource_type == _POLICY:
        return _POLICY_KEY
    try:
        natural_key = spec_for_type(resource_type).natural_key
    except KeyError:
        return None
    if natural_key is None:
        return None
    components: tuple[_Component, ...] = tuple(
        ("value", (name,)) for name in natural_key.attributes
    )
    if resource_type != _PEER:
        return components
    if not _complete([_path_value(value, path) for _, path in components]):
        components = (_PEER_FALLBACK,)
    return (_PEER_SERVER, *components)


def _live_ids(inputs: RekeyInputs) -> frozenset[str]:
    """Every object id the controller holds now, so none of them is stale."""
    live = {item.object_id for item in inputs.objects}
    live.update(part for record in inputs.records for part in record.import_id.split(":"))
    return frozenset(item for item in live if is_object_id(item))


def _unambiguous(evidence: set[tuple[str, str]]) -> dict[str, str]:
    """Each old id that pairs with exactly one new id, which no other old id takes."""
    news: dict[str, set[str]] = {}
    olds: dict[str, set[str]] = {}
    for old_id, new_id in evidence:
        news.setdefault(old_id, set()).add(new_id)
        olds.setdefault(new_id, set()).add(old_id)
    return {
        old_id: new_id
        for old_id, ids in news.items()
        for new_id in ids
        if len(ids) == 1 and len(olds[new_id]) == 1
    }


def _learn(
    inputs: RekeyInputs,
    refusals: tuple[Refusal, ...],
    blocks: dict[str, Mapping[str, object]],
    known: dict[str, str],
    live: frozenset[str],
) -> set[LearnedId]:
    """Pair the old and new ids every reference attribute of a known object held.

    Two kinds of object have both sides: one the refresh read in place, whose
    drift holds its values before the re-key, and a refused one matched to a
    record, whose state holds them. A record's keys are the controller's, so
    only attributes the provider names the same way pair there, which is how
    its natural key is read too.
    """
    sides: list[tuple[OpenTofuAddress, FrozenObject, FrozenObject]] = []
    previous = dict(inputs.plan.previous_run_state.resources)
    for address, value in inputs.plan.refreshed_state.resources:
        before = previous.get(address)
        if address.mode == "managed" and before is not None and before != value:  # noqa: E501  # pragma: no mutate — equivalent: previous is the refreshed state with drift laid over it, so every refreshed address has a before, tofu reports drift only for managed objects, and an unchanged object pairs each id with itself, which the live check below rejects
            sides.append((address, before, value))
    recorded = dict(inputs.state.resources)
    records = {(record.resource_type, record.import_id): record for record in inputs.records}
    for refusal in refusals:
        if refusal.import_id is None:
            continue
        address = parse_opentofu_address(refusal.address)
        before = recorded.get(address)
        if before is not None:
            sides.append(
                (address, before, records[(address.resource_type, refusal.import_id)].raw)
            )
    rows: set[LearnedId] = set()
    for address, before, after in sides:
        block = blocks.get(address.resource_type)
        if block is None:
            continue
        for path, old_id, new_id in _id_pairs(block, before, after, known):
            # Only a move from an id the controller dropped to an object it
            # holds is a re-key. That leaves alone an id the controller still
            # knows, and any id-shaped value that names no object, such as a
            # dynamic DNS login.
            if old_id not in live and new_id in live and is_object_id(old_id):
                rows.add(LearnedId(address.absolute, path, old_id, new_id))
    return rows


def _id_pairs(
    block: Mapping[str, object],
    before: FrozenObject,
    after: FrozenObject,
    known: dict[str, str],
) -> list[tuple[tuple[str | int, ...], str, str]]:
    """Pair what each writable string attribute held before with what it holds now.

    A list pairs element by element, and only when its length held. A set
    has no order, so it pairs only by elimination: after dropping what stayed
    and what an already known id explains, one element left on each side.
    """
    now = dict(_slots(after))
    pairs: list[tuple[tuple[str | int, ...], str, str]] = []
    for path, old in _slots(before):
        new = now.get(path)
        if isinstance(old, str):
            if isinstance(new, str) and _string_leaf(block, path) is not None:
                pairs.append((path, old, new))
            continue
        leaf = _string_leaf(block, (*path, 0))  # noqa: E501  # pragma: no mutate — equivalent: _string_leaf checks only that a position is an int, never which one
        if not isinstance(new, tuple) or leaf is None:
            continue
        if leaf.get("type") == ["list", "string"]:
            if len(old) == len(new):
                pairs.extend(
                    ((*path, position), item, new[position])
                    for position, item in enumerate(old)
                )
            continue
        explained = {known.get(item) for item in old}
        gone = [item for item in old if item not in new and known.get(item) not in new]
        came = [item for item in new if item not in old and item not in explained]
        if len(gone) == 1 and len(came) == 1:
            pairs.append(((*path, new.index(came[0])), gone[0], came[0]))
    return pairs


def _slots(
    value: FrozenValue, path: tuple[str, ...] = ()
) -> list[tuple[tuple[str, ...], str | tuple[str, ...]]]:
    """Every string, and every collection of strings, under nested objects."""
    if isinstance(value, FrozenObject):
        return [slot for key, item in value.items for slot in _slots(item, (*path, key))]
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, tuple) and all(isinstance(item, str) for item in value):
        return [(path, cast(tuple[str, ...], value))]  # noqa: E501  # pragma: no mutate — equivalent: cast does nothing at run time
    return []


def _check_learned(
    mappings: tuple[IdMapping, ...], rows: set[LearnedId]
) -> tuple[LearnedId, ...]:
    """Drop what a mapping already says and flag every pair something contradicts."""
    mapped = {(mapping.old_id, mapping.new_id) for mapping in mappings}
    claims = mapped | {(row.old_id, row.new_id) for row in rows}
    news: dict[str, set[str]] = {}
    olds: dict[str, set[str]] = {}
    for old_id, new_id in claims:
        news.setdefault(old_id, set()).add(new_id)
        olds.setdefault(new_id, set()).add(old_id)
    return tuple(
        sorted(
            (
                replace(row, conflict=len(news[row.old_id]) > 1 or len(olds[row.new_id]) > 1)
                for row in rows
                if (row.old_id, row.new_id) not in mapped
            ),
            key=lambda row: (row.old_id, row.address, repr(row.attribute_path)),
        )
    )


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
    inputs: RekeyInputs, mappings: tuple[IdMapping, ...], learned: tuple[LearnedId, ...]
) -> tuple[tuple[RekeyRewrite, ...], tuple[IdFinding, ...], IdMigrationPlan]:
    """Turn mapped ids into references, then rewrite what must stay literal.

    References follow generation's rules: the served schema decides which
    attributes can hold one, and the weakest edge of a cycle stays literal.
    A learned id belongs to an object no address manages, so it becomes a
    data lookup by name where generation would write one. Every mapped or
    learned id left after that still gets its new value.
    """
    module = inputs.module
    blocks = _block_addresses(module)
    references: dict[str, IdReplacement] = {
        mapping.old_id: ReferenceReplacement(f"{mapping.address}.id", import_id=mapping.new_id)
        for mapping in mappings
        if mapping.address in blocks
    }
    usable = {row.old_id: row.new_id for row in learned if not row.conflict}
    targets = reference_targets(managed=(), objects=inputs.objects, schema=inputs.schema,
                                module=module)
    by_new_id = dict(targets.mapping)
    by_lookup = dict(targets.lookups)
    lookups = []
    for old_id, new_id in sorted(usable.items()):
        found = by_new_id.get(new_id)
        if isinstance(found, ReferenceReplacement):
            references[old_id] = ReferenceReplacement(found.expression, import_id=new_id)
            if new_id in by_lookup:
                lookups.append((old_id, by_lookup[new_id]))
    first = plan_references(
        module=module,
        targets=ReferenceTargets(tuple(sorted(references.items())), tuple(lookups), frozenset()),
        schema=inputs.schema,
        owners=None,
        data_path=_data_path(module, {old_id for old_id, _ in lookups}),
    )
    literals = {mapping.old_id: mapping.new_id for mapping in mappings}
    literals.update(usable)
    second = plan_id_migration(
        reindex_module(module, first.candidates),
        {old_id: LiteralReplacement(new_id) for old_id, new_id in literals.items()},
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
                "no_data_source"
                if rewrite.old_id in usable and rewrite.old_id not in references
                else "not_referenceable",
            ),
        )
        for rewrite in second.rewrites
    )
    current = set(_live_ids(inputs))
    current.update(
        object_id
        for _, value in inputs.plan.refreshed_state.resources
        if (object_id := _object_id(value))
    )
    current.update(literals.values())
    refreshed = {
        address.absolute: value for address, value in inputs.plan.refreshed_state.resources
    }
    # An unmapped id the controller still knows is a live literal, not a
    # stale one, and so is one its own attribute reads back unchanged, such
    # as a dynamic DNS login that happens to look like a UUID. Only ids
    # nothing knows any more are worth reporting.
    left = tuple(
        finding
        for finding in second.findings
        if finding.value in literals
        or (
            finding.value not in current
            and _at(refreshed.get(finding.owner), finding.attribute_path) != finding.value
        )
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
    # The two passes index different bytes, but neither moves a line: data
    # blocks are only ever appended.
    ordered = sorted(
        rewrites,
        key=lambda item: (item.rewrite.source_path, item.rewrite.line, item.rewrite.old_id),
    )
    return tuple(ordered), left, migration


def _data_path(module: ModuleIndex, old_ids: set[str]) -> PurePosixPath | None:
    """The first native source holding one of *old_ids*, where its lookup goes."""
    for source in sorted(module.sources, key=lambda item: item.relative_path):
        if source.active and source.hcl is not None and any(
            old_id.encode() in source.source for old_id in old_ids
        ):
            return source.relative_path
    return None


def _at(value: FrozenValue, path: tuple[str | int, ...]) -> FrozenValue:
    for part in path:
        if isinstance(value, FrozenObject) and isinstance(part, str):
            value = dict(value.items).get(part)
        elif isinstance(value, tuple) and isinstance(part, int) and part < len(value):
            value = value[part]
        else:
            return None
    return value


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
