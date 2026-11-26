# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Rewrite committed object ids when the controller re-homes objects to new ids.

UniFi Network 11 replaces 24-hex object ids with UUIDs, and the old ids stop
resolving for many object types. Committed HCL carries them in import block
ids and in literal references inside resource and data blocks. Planning here
is pure over a ModuleIndex: it anchors one byte patch per id occurrence and
reports everything it found but would not touch, so the caller can decide
what to do about stale references. Committing reuses the recoverable file
transaction.

Generation uses the same planner to turn the ids it has just written into
references, so the ids it maps are whatever the controller uses today: 24-hex
before Network 11 and UUIDs after it.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Literal, TypeAlias

from .errors import UbitofuError
from .file_metadata import inspect_file_metadata, require_supported_metadata
from .file_transaction import prepare_transaction
from .hcl_index import ByteSpan, StringLiteralSpan, index_hcl
from .hcl_patches import BytePatch, apply_patches
from .module_index import (
    IndexedImport,
    IndexedSource,
    ModuleIndex,
    _address,
    reindex_module,
)
from .reconcile_model import FileIdentity
from .reconcile_renderer import ProposedFile
from .runtime import RuntimeSession
from .values import FrozenObject, FrozenValue

# Network 10 object ids are 24 hex digits; Network 11 re-keys them to UUIDs.
# Anything else is not an object id this module may map or call stale.
_OBJECT_ID = re.compile(
    r"[0-9a-fA-F]{24}"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# New ids are spliced into quoted literals byte for byte, so they must need no
# HCL escaping, and must not contain the composite import id separator.
_NEW_ID = re.compile(r"[0-9A-Za-z_-]+")
_IMPORT_SEPARATOR = ":"
# Ids in these positions have no resource address to check a reference
# against, so their existence is reported as unknown rather than dangling.
_UNCHECKED_ROOTS = frozenset(
    {"var", "local", "module", "each", "count", "path", "terraform", "self"}
)


def is_object_id(value: str) -> bool:
    """Whether *value* has the shape of a controller object id."""
    return _OBJECT_ID.fullmatch(value) is not None


@dataclass(frozen=True)
class LiteralReplacement:
    """Replace the old id with a new id string wherever it appears."""

    new_id: str


@dataclass(frozen=True)
class ReferenceReplacement:
    """Replace each whole literal holding the old id with a reference expression.

    Import block ids must stay literal, so an old id that is also an import id
    needs ``import_id``: the literal id the import block takes instead. An
    ``import_id`` equal to the old id keeps the import block as it is, which is
    how generation points other objects at a resource it is still importing.
    """

    expression: str
    import_id: str | None = None


IdReplacement: TypeAlias = LiteralReplacement | ReferenceReplacement

FindingReason: TypeAlias = Literal[
    "unmapped_object_id",
    "json_source_read_only",
    "outside_resource_or_data",
    "nonstructural_expression",
    "escaped_literal",
    "ineligible_attribute",
    "reference_cycle",
    "no_data_source",
]

# Called for each mapped id in a resource or data attribute before it is
# rewritten, with the owning address, the attribute path and the old id. A
# returned reason keeps the literal and reports it instead.
OccurrenceVeto: TypeAlias = Callable[[str, tuple[str | int, ...], str], FindingReason | None]


@dataclass(frozen=True)
class IdRewrite:
    """One anchored id replacement in an editable native source.

    ``owner`` is the resource or data address the literal sits in, or the
    ``to`` address of an import block. ``reference_target`` is the address a
    reference replacement points at; ``target_exists`` is None when that
    address is not a resource or data block, so it cannot be checked.
    """

    source_path: PurePosixPath
    span: ByteSpan
    line: int
    kind: Literal["import_id", "literal", "reference"]
    owner: str
    attribute_path: tuple[str | int, ...]
    old_id: str
    replacement: str
    reference_target: str | None = None
    target_exists: bool | None = None


@dataclass(frozen=True)
class IdFinding:
    """An id-shaped value the plan saw but deliberately did not rewrite.

    JSON sources have no byte spans in the module index, so their findings
    carry the JSON value path instead and leave ``span`` and ``line`` unset.
    """

    source_path: PurePosixPath
    span: ByteSpan | None
    line: int | None
    reason: FindingReason
    owner: str
    attribute_path: tuple[str | int, ...]
    value: str


@dataclass(frozen=True)
class IdMigrationPlan:
    """Every rewrite and finding for one map, plus the complete changed sources.

    ``not_found`` lists the old ids that appear nowhere in the module, neither
    rewritten nor reported as a finding.
    """

    module: ModuleIndex
    rewrites: tuple[IdRewrite, ...]
    findings: tuple[IdFinding, ...]
    not_found: tuple[str, ...]
    candidates: tuple[tuple[PurePosixPath, bytes], ...]


@dataclass(frozen=True)
class _Reference:
    expression: str
    target: str
    checked: bool


@dataclass(frozen=True)
class _Occurrence:
    source: IndexedSource
    literal: StringLiteralSpan
    owner: str
    kind: Literal["import", "attribute", "other"]
    attribute_path: tuple[str | int, ...]


def plan_id_migration(
    module: ModuleIndex,
    mapping: Mapping[str, IdReplacement],
    *,
    veto: OccurrenceVeto | None = None,
    owners: frozenset[str] | None = None,
) -> IdMigrationPlan:
    """Plan every id rewrite for *mapping* without reading or writing files.

    With *owners*, only literals inside those resource, data or import target
    addresses are rewritten or reported, so a caller that owns part of a module
    leaves the rest of it alone.
    """
    references = _validate_mapping(module, mapping)
    rewrites: list[IdRewrite] = []
    findings: list[IdFinding] = []
    kept: set[str] = set()
    patches: dict[PurePosixPath, list[BytePatch]] = {}
    for source in module.sources:
        if not source.active:
            continue
        if source.hcl is None:
            if source.json_value is not None:
                findings.extend(
                    finding
                    for finding in _json_findings(source, mapping)
                    if owners is None or finding.owner in owners
                )
            continue
        for occurrence in _native_occurrences(module, source):
            if owners is not None and occurrence.owner not in owners:
                continue
            _plan_occurrence(
                occurrence, mapping, references, veto, rewrites, findings, kept, patches
            )

    sources = {source.relative_path: source.source for source in module.sources}
    candidates = tuple(
        (path, apply_patches(sources[path], file_patches))
        for path, file_patches in sorted(patches.items())
    )
    # A rewrite that breaks parsing or module structure must never reach a
    # transaction, and only the rewritten module says whether a reference
    # replacement now points at a real block.
    rewritten = reindex_module(module, candidates)  # noqa: E501  # pragma: no mutate — equivalent: every replacement is validated to splice into a quoted literal or as a bare reference, so this guard never fails and a rewrite never changes a block address
    addresses = _block_addresses(rewritten)
    checked = tuple(
        rewrite
        if rewrite.target_exists is None
        else replace(rewrite, target_exists=rewrite.reference_target in addresses)
        for rewrite in sorted(rewrites, key=lambda item: (item.source_path, item.span))
    )
    seen = {rewrite.old_id for rewrite in rewrites} | kept
    seen.update(finding.value for finding in findings if finding.value in mapping)
    return IdMigrationPlan(
        module=module,
        rewrites=checked,
        findings=tuple(sorted(findings, key=_finding_order)),
        not_found=tuple(sorted(set(mapping).difference(seen))),
        candidates=candidates,
    )


def proposed_id_migration_files(
    plan: IdMigrationPlan, identities: tuple[FileIdentity, ...]
) -> tuple[ProposedFile, ...]:
    """Bind each changed candidate to the identity of the source it replaces."""
    by_path = {identity.relative_path: identity for identity in identities}
    originals = {source.relative_path: source.source for source in plan.module.sources}
    files: list[ProposedFile] = []
    for path, candidate in plan.candidates:
        identity = by_path.get(path)
        original = originals[path]
        if (
            identity is None
            or identity.size != len(original)
            or identity.sha256 != hashlib.sha256(original).hexdigest()
        ):
            raise ValueError("id migration source identity is stale")
        files.append(
            ProposedFile(
                relative_path=path,
                original=identity,
                candidate=candidate,
                candidate_sha256=hashlib.sha256(candidate).hexdigest(),
                mode=identity.mode,
            )
        )
    return tuple(files)


def commit_id_migration(*, session: RuntimeSession, plan: IdMigrationPlan) -> None:
    """Install every rewritten source in one recoverable transaction."""
    if not plan.candidates:
        return
    worktree_uid = session.workdir.stat().st_uid
    # pragma: no mutate start — equivalent: dropping relative_path; inspect_file_metadata
    # falls back to the file name, and every module source is a top-level file
    identities = tuple(
        require_supported_metadata(
            inspect_file_metadata(session.workdir / path, relative_path=path),
            worktree_uid=worktree_uid,
        )
        for path, _ in plan.candidates
    )
    # pragma: no mutate end
    try:
        files = proposed_id_migration_files(plan, identities)
    except ValueError as error:
        raise UbitofuError("transaction source identity is stale") from error
    prepare_transaction(workdir=session.workdir, files=files).commit()


def _validate_mapping(
    module: ModuleIndex, mapping: Mapping[str, IdReplacement]
) -> dict[str, _Reference]:
    references: dict[str, _Reference] = {}
    new_ids: dict[str, str] = {}
    expressions: dict[str, str] = {}
    for old_id, replacement in mapping.items():
        if not _OBJECT_ID.fullmatch(old_id):
            raise ValueError(f"old id is not a 24-hex or UUID object id: {old_id!r}")
        if isinstance(replacement, LiteralReplacement):
            literal: str | None = replacement.new_id
        elif isinstance(replacement, ReferenceReplacement):
            literal = replacement.import_id
            if replacement.expression in expressions:
                raise ValueError(
                    f"old ids {expressions[replacement.expression]} and {old_id} "
                    "map to the same reference"
                )
            expressions[replacement.expression] = old_id
            references[old_id] = _parse_reference(replacement.expression)
        else:
            raise ValueError(f"unsupported replacement for {old_id}")
        # A reference that keeps its own import id produces no new id.
        if literal is None or (
            isinstance(replacement, ReferenceReplacement) and literal == old_id
        ):
            continue
        if not _NEW_ID.fullmatch(literal):
            raise ValueError(f"new id for {old_id} is empty or not a plain id: {literal!r}")
        if literal == old_id:
            raise ValueError(f"old id {old_id} maps to itself")
        if literal in new_ids:
            raise ValueError(f"old ids {new_ids[literal]} and {old_id} map to the same new id")
        new_ids[literal] = old_id
    # A chained or cyclic map has no single correct answer: the result would
    # depend on whether an id is rewritten before or after it is produced.
    chained = sorted(set(mapping).intersection(new_ids))
    if chained:
        raise ValueError(f"id is both an old and a new id: {chained[0]}")
    owners = _import_object_ids(module.imports)
    for new_id, old_id in sorted(new_ids.items()):
        old_owners = owners.get(old_id, frozenset())
        conflicting = owners.get(new_id, frozenset()).difference(old_owners)
        if old_owners and conflicting:
            raise ValueError(
                f"new id {new_id} already belongs to {min(conflicting)}, not the "
                f"object at {min(old_owners)}"
            )
    return references


def _parse_reference(expression: str) -> _Reference:
    if not expression or expression != expression.strip() or "\n" in expression:
        raise ValueError(f"reference expression is not one line: {expression!r}")
    prefix = b'resource "x" "x" {\n  value = '  # noqa: E501  # pragma: no mutate — equivalent: any casing of the wrapper still frames the expression as the one attribute of one block
    source = prefix + expression.encode("utf-8") + b"\n}\n"  # noqa: E501  # pragma: no mutate — equivalent: "UTF-8" and "utf-8" name the same codec
    try:
        index = index_hcl(path=PurePosixPath("reference.tf"), source=source)  # noqa: E501  # pragma: no mutate — equivalent: index_hcl ignores its path
    except ValueError as error:
        raise ValueError(f"reference expression does not parse: {expression!r}") from error
    whole = ByteSpan(len(prefix), len(source) - 3)
    # pragma: no mutate start — equivalent: joining the two attribute clauses with and;
    # a reference spanning the whole value is only possible when the value is
    # the block's one attribute, so the attribute clauses never decide alone
    if (
        len(index.attributes) != 1
        or index.attributes[0].expression != whole
        or len(index.references) != 1
        or index.references[0].expression != whole
    ):
        raise ValueError(f"replacement expression is not a plain reference: {expression!r}")
    # pragma: no mutate end
    traversal = index.references[0].traversal
    if traversal[0] in _UNCHECKED_ROOTS:
        return _Reference(expression, _address(traversal), checked=False)  # noqa: E501  # pragma: no mutate — equivalent: checked=None is as falsy as False to its one reader, _plan_occurrence
    width = 3 if traversal[0] == "data" else 2
    if len(traversal) <= width or not all(isinstance(part, str) for part in traversal[:width]):
        raise ValueError(f"reference does not name a block attribute: {expression!r}")
    return _Reference(expression, ".".join(str(part) for part in traversal[:width]), checked=True)


def _import_object_ids(imports: tuple[IndexedImport, ...]) -> dict[str, frozenset[str]]:
    # The last component is the object's own id; leading components such as
    # the site or a WireGuard peer's network belong to other objects.
    owners: dict[str, set[str]] = {}
    for item in imports:
        owners.setdefault(item.import_id.split(_IMPORT_SEPARATOR)[-1], set()).add(item.address)
    return {object_id: frozenset(addresses) for object_id, addresses in owners.items()}


def _native_occurrences(module: ModuleIndex, source: IndexedSource) -> list[_Occurrence]:
    assert source.hcl is not None
    imports = [
        item
        for item in module.imports
        if item.source_path == source.relative_path and item.block is not None
    ]
    occurrences: list[_Occurrence] = []
    for literal in source.hcl.strings:
        block, name = literal.attribute
        chain = (*block.parents, (block.kind, block.labels))
        top_kind, top_labels = chain[0]
        nested: list[str | int] = []
        for nested_kind, nested_labels in chain[1:]:
            nested.extend((nested_kind, *nested_labels))
        path = (*nested, name, *literal.value_path)
        if top_kind == "import" and len(chain) == 1 and name == "id":
            # pragma: no mutate start — equivalent: strict bounds; a literal never shares its
            # first or last byte with the block holding it. The dropped None default is
            # not equivalent and test_only_an_indexed_import_block_id_is_an_import_id
            # covers it
            owner = next(
                (
                    item.address
                    for item in imports
                    if item.block is not None
                    and item.block.whole.start <= literal.whole.start
                    and literal.whole.end <= item.block.whole.end
                ),
                None,
            )
            # pragma: no mutate end
            if owner is not None and literal.structural and literal.value_path == ():
                occurrences.append(_Occurrence(source, literal, owner, "import", path))
                continue
        owner_address = _owner_address(top_kind, top_labels)
        # pragma: no mutate start — equivalent: respelling "attribute"; _plan_occurrence only
        # tests for "import" and "other". The or mutant is not equivalent and
        # test_other_two_label_blocks_are_not_resources covers it
        position: Literal["attribute", "other"] = (
            "attribute" if top_kind in {"resource", "data"} and len(top_labels) == 2 else "other"
        )
        # pragma: no mutate end
        occurrences.append(_Occurrence(source, literal, owner_address, position, path))
    return occurrences


def _plan_occurrence(
    occurrence: _Occurrence,
    mapping: Mapping[str, IdReplacement],
    references: Mapping[str, _Reference],
    veto: OccurrenceVeto | None,
    rewrites: list[IdRewrite],
    findings: list[IdFinding],
    kept: set[str],
    patches: dict[PurePosixPath, list[BytePatch]],
) -> None:
    source = occurrence.source.source
    literal = occurrence.literal
    content = source[literal.content.start : literal.content.end]
    path = occurrence.source.relative_path
    if _escaped(content):
        value = _decode_escaped(content)
        components = value.split(_IMPORT_SEPARATOR) if occurrence.kind == "import" else [value]
        if any(component in mapping for component in components):
            findings.append(_finding(occurrence, "escaped_literal", value))
        elif any(_OBJECT_ID.fullmatch(component) for component in components):
            findings.append(_finding(occurrence, "unmapped_object_id", value))
        return
    text = content.decode("utf-8")  # noqa: E501  # pragma: no mutate — equivalent: "UTF-8" and "utf-8" name the same codec
    if occurrence.kind == "import":
        offset = literal.content.start
        for component in text.split(_IMPORT_SEPARATOR):
            span = ByteSpan(offset, offset + len(component))
            offset = span.end + 1
            replacement = mapping.get(component)
            if replacement is None:
                if _OBJECT_ID.fullmatch(component):
                    findings.append(
                        _finding(occurrence, "unmapped_object_id", component, span)
                    )
                continue
            new_id = (
                replacement.new_id
                if isinstance(replacement, LiteralReplacement)
                else replacement.import_id
            )
            if new_id is None:
                raise ValueError(
                    f"import id for {occurrence.owner} must stay literal: map {component} "
                    "to a reference with an import_id"
                )
            if new_id == component:
                kept.add(component)
                continue
            rewrites.append(
                IdRewrite(
                    path,
                    span,
                    _line(source, span.start),
                    "import_id",
                    occurrence.owner,
                    occurrence.attribute_path,
                    component,
                    new_id,
                )
            )
            # pragma: no mutate start — equivalent: the patch reason is never read
            patches.setdefault(path, []).append(
                BytePatch(span, component.encode(), new_id.encode(), "rewrite import id")
            )
            # pragma: no mutate end
        return
    replacement = mapping.get(text)
    if replacement is None:
        if _OBJECT_ID.fullmatch(text):
            findings.append(_finding(occurrence, "unmapped_object_id", text))
        return
    if occurrence.kind == "other":
        findings.append(_finding(occurrence, "outside_resource_or_data", text))
        return
    if not occurrence.literal.structural:
        findings.append(_finding(occurrence, "nonstructural_expression", text))
        return
    vetoed = None if veto is None else veto(occurrence.owner, occurrence.attribute_path, text)
    if vetoed is not None:
        findings.append(_finding(occurrence, vetoed, text))
        return
    if isinstance(replacement, LiteralReplacement):
        span = literal.content
        rewrite = IdRewrite(
            path,
            span,
            _line(source, span.start),
            "literal",
            occurrence.owner,
            occurrence.attribute_path,
            text,
            replacement.new_id,
        )
        expected = content
    else:
        reference = references[text]
        if reference.target == occurrence.owner:
            raise ValueError(f"{occurrence.owner} would reference itself in place of {text}")
        span = literal.whole
        # pragma: no mutate start — equivalent: True for the False placeholder; any
        # non-None target_exists is replaced by the check against the rewritten
        # module. The other fields are pinned by the fixture rewrite tests
        rewrite = IdRewrite(
            path,
            span,
            _line(source, span.start),
            "reference",
            occurrence.owner,
            occurrence.attribute_path,
            text,
            reference.expression,
            reference.target,
            False if reference.checked else None,
        )
        # pragma: no mutate end
        expected = source[span.start : span.end]
    rewrites.append(rewrite)
    # pragma: no mutate start — equivalent: the patch reason is never read
    patches.setdefault(path, []).append(
        BytePatch(span, expected, rewrite.replacement.encode(), f"rewrite {rewrite.kind} id")
    )
    # pragma: no mutate end


def _json_findings(
    source: IndexedSource, mapping: Mapping[str, IdReplacement]
) -> list[IdFinding]:
    assert source.json_value is not None
    findings: list[IdFinding] = []

    def visit(value: FrozenValue, path: tuple[str | int, ...]) -> None:
        if isinstance(value, FrozenObject):
            for key, item in value.items:
                if key != "//":
                    visit(item, (*path, key))
        elif isinstance(value, tuple):
            for position, item in enumerate(value):
                visit(item, (*path, position))
        elif isinstance(value, str):
            is_import_id = len(path) == 3 and path[0] == "import" and path[2] == "id"
            components = value.split(_IMPORT_SEPARATOR) if is_import_id else [value]
            for component in components:
                if component in mapping:
                    reason: FindingReason = "json_source_read_only"
                elif _OBJECT_ID.fullmatch(component):
                    reason = "unmapped_object_id"
                else:
                    continue
                owner, attribute_path = _json_owner(root, path)
                findings.append(
                    IdFinding(
                        source.relative_path, None, None, reason, owner, attribute_path, component
                    )
                )

    root = source.json_value
    visit(root, ())
    return findings


def _json_owner(
    root: FrozenValue, path: tuple[str | int, ...]
) -> tuple[str, tuple[str | int, ...]]:
    # Name JSON findings the way native ones are named, so a caller can treat
    # both alike; module_index has already validated the section shapes.
    section = path[0] if path else ""  # noqa: E501  # pragma: no mutate — equivalent: an empty path reaches the last return whatever placeholder section it gets
    if section in {"resource", "data"} and len(path) > 3:  # noqa: E501  # pragma: no mutate — equivalent: >= 3, since module_index rejects a resource or data label whose value is not an object; the other mutants on this line are covered by test_json_comments_composites_and_owners_follow_terraform_json
        prefix = "" if section == "resource" else "data."
        return f"{prefix}{path[1]}.{path[2]}", path[3:]
    if section == "import" and len(path) > 2 and isinstance(root, FrozenObject):  # noqa: E501  # pragma: no mutate — equivalent: >= 2, since module_index only accepts JSON imports as a list of objects; the other mutants on this line are covered by test_json_comments_composites_and_owners_follow_terraform_json
        imports = dict(root.items)["import"]
        assert isinstance(imports, tuple) and isinstance(path[1], int)  # noqa: E501  # pragma: no mutate — equivalent: the assert restates the import shape module_index has already validated
        block = imports[path[1]]
        assert isinstance(block, FrozenObject)
        return str(dict(block.items)["to"]), path[2:]
    return ".".join(str(part) for part in path[:1]), path[1:]  # noqa: E501  # pragma: no mutate — equivalent: path[:1] holds at most one part, so the separator never appears


def _finding(
    occurrence: _Occurrence,
    reason: FindingReason,
    value: str,
    span: ByteSpan | None = None,
) -> IdFinding:
    selected = occurrence.literal.whole if span is None else span
    return IdFinding(
        occurrence.source.relative_path,
        selected,
        _line(occurrence.source.source, selected.start),
        reason,
        occurrence.owner,
        occurrence.attribute_path,
        value,
    )


def _finding_order(item: IdFinding) -> tuple[PurePosixPath, int, str]:
    # Native findings never share a start. JSON ones have no span, but the
    # walk already visits them in key and list-position order, and the sort
    # is stable, so the attribute path needs no key of its own.
    start = -1 if item.span is None else item.span.start  # noqa: E501  # pragma: no mutate — equivalent: one source never mixes span-less JSON findings with native ones, so any placeholder start sorts the same
    return item.source_path, start, item.owner


def _escaped(content: bytes) -> bool:
    return b"\\" in content or b"$${" in content or b"%%{" in content


def _decode_escaped(content: bytes) -> str:
    # Only used to decide whether an escaped literal deserves a finding, so a
    # JSON-compatible decode of the backslash escapes is close enough.
    try:
        value = json.loads(b'"' + content + b'"')
    except (UnicodeDecodeError, json.JSONDecodeError):
        return content.decode("utf-8")  # noqa: E501  # pragma: no mutate — equivalent: "UTF-8" and "utf-8" name the same codec; this also hides codecs that raise, which test_hcl_only_escapes_are_skipped_not_fatal covers
    return str(value).replace("$${", "${").replace("%%{", "%{")


def _block_addresses(module: ModuleIndex) -> frozenset[str]:
    addresses = {resource.address for resource in module.resources}
    for source in module.sources:
        if not source.active:
            continue
        if source.hcl is not None:
            addresses.update(
                "data." + ".".join(block.key.labels)
                for block in source.hcl.blocks
                if not block.key.parents
                and block.key.kind == "data"
                and len(block.key.labels) == 2
            )
        elif isinstance(source.json_value, FrozenObject):
            data = dict(source.json_value.items).get("data")
            if isinstance(data, FrozenObject):
                for data_type, names in data.items:
                    if isinstance(names, FrozenObject):
                        addresses.update(f"data.{data_type}.{name}" for name, _ in names.items)
    return frozenset(addresses)


def _owner_address(kind: str, labels: tuple[str, ...]) -> str:
    if kind == "resource":
        return ".".join(labels)
    return ".".join((kind, *labels))


def _line(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1  # noqa: E501  # pragma: no mutate — equivalent: a None start counts from 0; this also hides a start of 1, which test_reference_targets_exist_only_as_the_kind_of_block_they_name covers

