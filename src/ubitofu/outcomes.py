# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Stable command outcomes, receipts, and intentionally small output plumbing."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shlex
import stat
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import IO, Literal, cast

from .errors import ReceiptPathComponent, ReceiptPathError, ReceiptPathProblem, UbitofuError
from .reconcile_model import ControllerObject
from .values import FrozenObject, FrozenValue, freeze_value

_SCHEMA = "dev.ubitofu.receipt"
_VERSION = 1
_MAX_RECEIPT_BYTES = 128 * 1024
_MAX_RECEIPT_DEPTH = 16
_MAX_RECEIPT_VALUES = 4096
_MAX_RECEIPT_STRING = 240
_OPAQUE_REFERENCE = re.compile(r"^ref-[0-9a-f]{64}$")
_ATTRIBUTE_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$|^\*$")
_SUBJECT_IDENTIFIER = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")
_ENDPOINT_SUBJECT_IDENTIFIER = re.compile(r"^[A-Za-z0-9_./:{}-]{1,120}$")
_ITEM_VOCABULARY: dict[str, tuple[Literal["info", "warning", "blocking"], str]] = {
    "advisory": ("warning", "operator attention advised"),
    "captured_change": ("info", "captured controller changes"),
    "reconciliation_blocked": ("blocking", "reconciliation blocked"),
    "no_change": ("info", "no managed change"),
    "code_only_change": ("info", "preserved declared change"),
    "live_only_change": ("info", "captured controller changes"),
    "concurrent_change_converged": ("info", "concurrent changes converged"),
    "concurrent_value_conflict": ("blocking", "concurrent values conflict"),
    "computed_or_unknown": ("warning", "computed values require attention"),
    "secret_suppressed": ("warning", "secret values remain suppressed"),
    "concurrent_secret_conflict": ("blocking", "concurrent secret values conflict"),
    "live_secret_change_uncapturable": (
        "blocking",
        "controller secret change cannot be captured",
    ),
    "incomparable_secret_observation": (
        "blocking",
        "controller secret observation is incomparable",
    ),
    "secret_freshness_unverified": (
        "warning",
        "saved plan does not verify current secret values",
    ),
    "live_resource_new": ("info", "captured new controller resource"),
    "controller_resource_deleted": ("info", "captured controller resource deletion"),
    "controller_id_changed": ("blocking", "controller replaced the resource id"),
    "controller_id_change_ambiguous": (
        "blocking",
        "controller id change cannot be matched uniquely",
    ),
    "pending_create": ("warning", "declared resource is pending create"),
    "pending_delete": ("warning", "declared resource is pending delete"),
    "pending_forget": ("warning", "declared resource is pending forget"),
    "state_orphaned": ("blocking", "state resource is orphaned"),
    "committed_not_in_state": ("blocking", "declared resource is absent from state"),
    "forbidden_device_create": ("blocking", "managed device creation is forbidden"),
    "unsupported_address": ("blocking", "resource address is unsupported"),
    "stale_controller_observation": ("blocking", "controller observation is stale"),
    "incomparable_controller_observation": ("blocking", "controller observation is incomparable"),
    "unstable_collection_identity": ("blocking", "collection identity is unstable"),
    "delete_modify_conflict": ("blocking", "delete conflicts with modification"),
    "replacement_requires_attention": ("blocking", "replacement requires attention"),
    "json_source_read_only": ("blocking", "JSON source is read only"),
    "dangling_reference": ("blocking", "deletion leaves a dangling reference"),
    "declared_complex_drift": ("blocking", "declared complex value drifted"),
    "source_ownership_ambiguous": ("blocking", "source ownership is ambiguous"),
    "plan_allowed": ("info", "saved plan is allowed"),
    "unsafe_plan": ("blocking", "saved plan is unsafe"),
    "generation_preview": ("info", "generation preview is ready"),
    "generation_blocked": ("blocking", "generation preview is blocked"),
    "coverage_gap": ("warning", "controller coverage is incomplete"),
    "accepted_exclusion": ("warning", "controller object is intentionally excluded"),
    "unmapped_object_id": ("warning", "object id matches no enumerated object"),
    "unresolvable_object_id": ("warning", "object id has no provider lookup"),
    "reference_cycle_broken": ("warning", "reference cycle keeps an object id literal"),
    "ineligible_object_id": ("warning", "object id attribute cannot hold a reference"),
    "unmapped_controller_resource": ("warning", "controller resource is unmapped"),
    "unsupported_endpoint": ("warning", "controller endpoint is unsupported"),
    "inspection_complete": ("info", "inspection is complete"),
    "health_snapshot_captured": ("info", "health snapshot captured"),
    "health_snapshot_failed": ("blocking", "health snapshot is unavailable"),
    "health_unchanged": ("info", "health is unchanged"),
    "health_recovered": ("info", "health recovered"),
    "health_degraded": ("blocking", "health degraded"),
    "health_unknown_new": ("blocking", "new health status is unknown"),
    "health_subsystem_added": ("info", "health subsystem added"),
    "health_subsystem_missing": ("blocking", "health subsystem is missing"),
    "health_baseline_missing": ("blocking", "health baseline is unavailable"),
    "object_id_rehomed": ("info", "provider re-homed the object id"),
    "object_id_matched": ("warning", "object must be re-imported under its new id"),
    "object_id_learned": ("info", "object id learned from an attribute"),
    "object_id_learn_conflict": ("blocking", "learned object id maps two ways"),
    "object_id_vanished": ("warning", "object vanished and nothing replaces it"),
    "object_id_deferred": ("warning", "object was not planned around a refused object"),
    "object_id_left_literal": ("warning", "object id left literal"),
    "rekey_blocked": ("blocking", "id migration blocked"),
}


@dataclass(frozen=True)
class _CommandProfile:
    summary: str
    items: Mapping[str, tuple[Literal["info", "warning", "blocking"], str]]
    digest_names: frozenset[str]
    payload_kind: Literal["none", "preview", "health", "rekey"]


def _profile(
    summary: str,
    reasons: frozenset[str],
    digest_names: frozenset[str],
    payload_kind: Literal["none", "preview", "health", "rekey"],
) -> _CommandProfile:
    return _CommandProfile(
        summary,
        MappingProxyType({reason: _ITEM_VOCABULARY[reason] for reason in reasons}),
        digest_names,
        payload_kind,
    )


_RECONCILE_REASONS = frozenset(
    {
        "advisory",
        "captured_change",
        "reconciliation_blocked",
        "no_change",
        "code_only_change",
        "live_only_change",
        "concurrent_change_converged",
        "concurrent_value_conflict",
        "computed_or_unknown",
        "secret_suppressed",
        "concurrent_secret_conflict",
        "live_secret_change_uncapturable",
        "incomparable_secret_observation",
        "secret_freshness_unverified",
        "live_resource_new",
        "controller_resource_deleted",
        "controller_id_changed",
        "controller_id_change_ambiguous",
        "pending_create",
        "pending_delete",
        "pending_forget",
        "state_orphaned",
        "committed_not_in_state",
        "forbidden_device_create",
        "unsupported_address",
        "stale_controller_observation",
        "incomparable_controller_observation",
        "unstable_collection_identity",
        "delete_modify_conflict",
        "replacement_requires_attention",
        "json_source_read_only",
        "dangling_reference",
        "declared_complex_drift",
        "source_ownership_ambiguous",
    }
)
# Literal ids a reference plan kept in HCL that generation or reconciliation wrote.
_REFERENCE_REASONS = frozenset(
    {
        "unmapped_object_id",
        "unresolvable_object_id",
        "reference_cycle_broken",
        "ineligible_object_id",
    }
)
COMMAND_PROFILES: Mapping[str, _CommandProfile] = MappingProxyType(
    {
        "generate": _profile(
            "generation preview complete",
            frozenset(
                {
                    "generation_preview",
                    "generation_blocked",
                    "coverage_gap",
                    "accepted_exclusion",
                    "advisory",
                }
            )
            | _REFERENCE_REASONS,
            frozenset({"active_source", "controller", "controller_objects", "provider_schema"}),
            "preview",
        ),
        "reconcile": _profile(
            "reconciliation complete",
            _RECONCILE_REASONS | _REFERENCE_REASONS,
            frozenset({"active_source", "controller", "controller_objects", "provider_schema"}),
            "preview",
        ),
        "check": _profile(
            "saved plan check complete",
            (_RECONCILE_REASONS - frozenset({"captured_change", "reconciliation_blocked"}))
            | frozenset({"plan_allowed", "unsafe_plan"}),
            frozenset({"saved_plan", "active_source", "plan_time_live", "fresh_controller"}),
            "none",
        ),
        "inspect": _profile(
            "inspection complete",
            frozenset(
                {
                    "inspection_complete",
                    "coverage_gap",
                    "accepted_exclusion",
                    "unmapped_controller_resource",
                    "unsupported_endpoint",
                    "advisory",
                }
            ),
            frozenset({"controller", "provider_schema"}),
            "none",
        ),
        "rekey": _profile(
            "id migration complete",
            frozenset(
                {
                    "object_id_rehomed",
                    "object_id_matched",
                    "object_id_learned",
                    "object_id_learn_conflict",
                    "object_id_vanished",
                    "object_id_deferred",
                    "object_id_left_literal",
                    "controller_id_change_ambiguous",
                    "json_source_read_only",
                    "rekey_blocked",
                    "no_change",
                }
            ),
            frozenset({"active_source", "controller"}),
            "rekey",
        ),
        "health_snapshot": _profile(
            "health snapshot complete",
            frozenset({"health_snapshot_captured", "health_snapshot_failed", "advisory"}),
            frozenset({"controller"}),
            "health",
        ),
        "health_compare": _profile(
            "health comparison complete",
            frozenset(
                {
                    "health_unchanged",
                    "health_recovered",
                    "health_degraded",
                    "health_unknown_new",
                    "health_subsystem_added",
                    "health_subsystem_missing",
                    "health_baseline_missing",
                    "advisory",
                }
            ),
            frozenset({"health_before", "health_after"}),
            "health",
        ),
    }
)
HEALTH_RANKS: Mapping[str, int] = MappingProxyType(
    {"ok": 0, "warning": 1, "error": 2, "unknown": 3}
)
# The id migration receipt names object ids on purpose: the operator's import
# commands need them, and committed HCL already carries them.
_NONE = type(None)
_PREVIEW_KEYS = frozenset({"changed_paths", "candidate_digests"})
_REKEY_ROWS: Mapping[str, Mapping[str, tuple[type, ...]]] = MappingProxyType(
    {
        "mappings": {"address": (str,), "old_id": (str,), "new_id": (str,), "source": (str,)},
        "learned": {
            "source": (str,),
            "old_id": (str,),
            "new_id": (str,),
            "reason": (str, _NONE),
        },
        "refused": {
            "address": (str,),
            "origin": (str,),
            "old_id": (str, _NONE),
            "status": (str,),
            "import_id": (str, _NONE),
        },
        "rewrites": {
            "source_path": (str,),
            "line": (int,),
            "kind": (str,),
            "owner": (str,),
            "old_id": (str,),
            "replacement": (str,),
            "reason": (str, _NONE),
        },
        "literals": {
            "source_path": (str,),
            "line": (int, _NONE),
            "owner": (str,),
            "attribute_path": (str,),
            "value": (str,),
            "reason": (str,),
        },
    }
)
_REKEY_SECTIONS = (
    ("Id mappings:", "mappings", "{address} {old_id} -> {new_id} ({source})"),
    ("Learned from attributes:", "learned", "{source} {old_id} -> {new_id}"),
    ("Refused or replaced objects:", "refused", "{address} {old_id} {status} ({origin})"),
    ("Rewrites:", "rewrites", "{source_path}:{line} {kind} {old_id} -> {replacement}"),
    ("Left literal:", "literals", "{source_path}:{line} {owner} {attribute_path} {value}"),
)


@dataclass(frozen=True)
class _FileFacts:
    device: int
    inode: int
    mode: int
    uid: int
    size: int
    mtime_ns: int


@dataclass(frozen=True)
class _DirectoryFacts:
    device: int
    inode: int
    mode: int
    uid: int


@dataclass(frozen=True)
class _OutputTarget:
    destination: Path
    owner_uid: int
    destination_facts: _FileFacts | None
    parents: tuple[tuple[Path, _DirectoryFacts], ...]


@dataclass(frozen=True)
class OutcomeSubject:
    """One validated, value-free controller or provider subject."""

    kind: Literal["endpoint", "field", "section", "resource", "object"]
    identifier: str

    def __post_init__(self) -> None:
        if self.kind not in {"endpoint", "field", "section", "resource", "object"}:
            raise ValueError("invalid public outcome subject")
        identifier_pattern = (
            _ENDPOINT_SUBJECT_IDENTIFIER
            if self.kind == "endpoint"
            else _SUBJECT_IDENTIFIER
        )
        if not isinstance(self.identifier, str) or identifier_pattern.fullmatch(
            self.identifier
        ) is None:
            raise ValueError("invalid public outcome subject")
        if self.kind == "endpoint" and any(
            segment in {"", ".", ".."} for segment in self.identifier.split("/")
        ):
            raise ValueError("invalid public outcome subject")


@dataclass(frozen=True)
class OutcomeItem:
    """One bounded, public explanation of a completed command."""

    reason_code: str
    severity: Literal["info", "warning", "blocking"]
    address: str | None
    message: str
    source_path: str | None = None
    attribute_paths: tuple[tuple[str | int, ...], ...] = ()
    subject: OutcomeSubject | None = None

    def __post_init__(self) -> None:
        expected = _ITEM_VOCABULARY.get(self.reason_code)
        if expected is None or (self.severity, self.message) != expected:
            raise ValueError("unsupported public outcome item")
        _validate_reference(self.address)
        _validate_source_path(self.source_path)
        if self.subject is not None and not isinstance(self.subject, OutcomeSubject):
            raise ValueError("invalid public outcome subject")
        normalized_paths = tuple(sorted(set(self.attribute_paths), key=repr))
        if len(normalized_paths) > 32:
            raise ValueError("too many public attribute paths")
        for path in normalized_paths:
            if not path or len(path) > 16:
                raise ValueError("invalid public attribute path")
            for segment in path:
                if isinstance(segment, bool) or not isinstance(segment, str | int):
                    raise ValueError("invalid public attribute path")
                if isinstance(segment, str) and _ATTRIBUTE_SEGMENT.fullmatch(segment) is None:
                    raise ValueError("invalid public attribute path")
                if isinstance(segment, int) and not 0 <= segment <= 1_000_000:
                    raise ValueError("invalid public attribute path")
        object.__setattr__(self, "attribute_paths", normalized_paths)


@dataclass(frozen=True)
class CommandOutcome:
    """The sole, immutable source for both human and machine command results."""

    command: str
    changed: bool
    blocked: bool
    summary: str
    items: tuple[OutcomeItem, ...]
    input_digests: tuple[tuple[str, str], ...]
    payload: FrozenValue | None

    def __post_init__(self) -> None:
        if not isinstance(self.changed, bool) or not isinstance(self.blocked, bool):
            raise ValueError("outcome flags must be booleans")
        profile = _command_profile(self.command)
        if profile.summary != self.summary:
            raise ValueError("unsupported public outcome summary")
        if not all(isinstance(item, OutcomeItem) for item in self.items):
            raise ValueError("outcome items must be typed")
        if any(
            profile.items.get(item.reason_code) != (item.severity, item.message)
            for item in self.items
        ):
            raise ValueError("outcome item is not allowed for command")
        has_blocking_item = any(item.severity == "blocking" for item in self.items)
        if self.blocked != has_blocking_item:
            raise ValueError("outcome blocking flag disagrees with items")
        object.__setattr__(self, "items", tuple(sorted(self.items, key=_item_sort_key)))
        object.__setattr__(self, "input_digests", _normalise_digests(self.input_digests, profile))
        object.__setattr__(
            self, "payload", _validate_payload(self.command, profile, self.payload)
        )


@dataclass(frozen=True)
class ReceiptEnvelope:
    """Versioned public receipt envelope."""

    outcome: CommandOutcome
    schema: Literal["dev.ubitofu.receipt"] = "dev.ubitofu.receipt"
    version: Literal[1] = 1

    def __post_init__(self) -> None:
        if self.schema != _SCHEMA or self.version != _VERSION:
            raise ValueError("unsupported receipt envelope")


def exit_code(outcome: CommandOutcome) -> Literal[0, 3]:
    """Map an already-classified domain result to its only two domain exits."""
    return 3 if outcome.blocked else 0


def render_human(outcome: CommandOutcome) -> str:
    """Render one bounded outcome without inspecting source controller artifacts."""
    lines = [outcome.summary]
    for item in outcome.items:
        location = "" if item.address is None else f" {item.address}"
        if item.source_path is not None:
            location += f" source={item.source_path}"
        if item.attribute_paths:
            location += " paths=" + ",".join(
                _render_attribute_path(path) for path in item.attribute_paths
            )
        if item.subject is not None:
            location += f" {item.subject.kind}={item.subject.identifier}"
        lines.append(f"{item.severity} {item.reason_code}{location}: {item.message}")
    payload_kind = _command_profile(outcome.command).payload_kind
    if payload_kind == "rekey":
        lines.extend(_render_rekey(outcome.payload))
    if payload_kind in {"preview", "rekey"}:
        changed_paths = _preview_changed_paths(outcome.payload)
        if changed_paths:
            lines.append("Changed paths:")
            lines.extend(f"  {path}" for path in changed_paths)
    return "\n".join(lines) + "\n"


def render_json(outcome: CommandOutcome) -> bytes:
    """Return canonical version-one receipt bytes."""
    document = _receipt_document(ReceiptEnvelope(outcome))
    _validate_receipt_shape(document)
    rendered = _canonical_json(document)
    if len(rendered) > _MAX_RECEIPT_BYTES:
        raise ValueError("receipt is too large")
    return rendered


def decode_receipt(raw: bytes) -> ReceiptEnvelope:
    """Decode a version-one receipt while ignoring future optional fields."""
    if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_RECEIPT_BYTES:
        raise UbitofuError("invalid receipt")
    try:
        decoded = json.loads(
            raw,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
        _validate_receipt_shape(decoded)
    except (RecursionError, TypeError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise UbitofuError("invalid receipt") from exc
    if not isinstance(decoded, dict):
        raise UbitofuError("invalid receipt")
    if decoded.get("schema") != _SCHEMA or decoded.get("version") != _VERSION:
        raise UbitofuError("unsupported receipt")
    if "outcome" not in decoded:
        raise UbitofuError("invalid receipt")
    return ReceiptEnvelope(_decode_outcome(decoded["outcome"]))


def digest_active_source(files: Iterable[tuple[PurePosixPath, bytes]]) -> str:
    """Digest exact active-source paths and bytes with unambiguous framing."""
    entries: list[tuple[bytes, bytes]] = []
    for path, content in files:
        if not isinstance(path, PurePosixPath) or not isinstance(content, bytes):
            raise ValueError("invalid active source digest input")
        _validate_relative_path(path)
        encoded_path = path.as_posix().encode("utf-8")
        if any(existing_path == encoded_path for existing_path, _ in entries):
            raise ValueError("duplicate active source path")
        entries.append((encoded_path, content))
    return _framed_digest(b"dev.ubitofu.active-source.v1", sorted(entries))


def digest_controller_observations(
    observations: Iterable[tuple[str, FrozenValue]],
) -> str:
    """Digest normalized, non-secret observations with explicit value framing."""
    entries: list[tuple[bytes, bytes]] = []
    for address, values in observations:
        if not isinstance(address, str):
            raise ValueError("invalid controller digest address")
        encoded_address = address.encode("utf-8")
        if any(existing_address == encoded_address for existing_address, _ in entries):
            raise ValueError("duplicate controller observation address")
        entries.append((encoded_address, _canonical_json(_thaw(values))))
    return _framed_digest(b"dev.ubitofu.controller-observations.v1", sorted(entries))


def digest_provider_schema(
    resources: Iterable[tuple[str, FrozenObject]],
    data_sources: Iterable[tuple[str, FrozenObject]] = (),
) -> str:
    """Digest the immutable provider resource and data source schemas consumed by a command.

    A data source is keyed as ``data.<type>``, which no resource type can be,
    so a command that reads no data source keeps the resource-only digest.
    """
    entries: list[tuple[bytes, bytes]] = []
    keyed = [*resources, *((f"data.{name}", schema) for name, schema in data_sources)]
    for resource_type, schema in keyed:
        if not isinstance(resource_type, str) or not isinstance(schema, FrozenObject):
            raise ValueError("invalid provider schema digest input")
        encoded_type = resource_type.encode("utf-8")
        if any(existing_type == encoded_type for existing_type, _ in entries):
            raise ValueError("duplicate provider schema resource")
        entries.append((encoded_type, _canonical_json(_thaw(schema))))
    return _framed_digest(b"dev.ubitofu.provider-schema.v1", sorted(entries))


def digest_controller_objects(objects: Iterable[ControllerObject]) -> str:
    """Digest the enumerated controller objects a command resolved ids against."""
    entries = sorted(
        (
            _canonical_json(
                [obj.endpoint, list(obj.resource_types), obj.object_id, obj.name, obj.site]
            ),
            b"",
        )
        for obj in objects
    )
    return _framed_digest(b"dev.ubitofu.controller-objects.v1", entries)


def reconcile_outcome(preview: object) -> CommandOutcome:
    """Build one value-free public outcome from a typed reconciliation preview."""
    from .reconcile_renderer import ReconcilePreview  # noqa: PLC0415

    if not isinstance(preview, ReconcilePreview):
        raise TypeError("reconciliation preview must be typed")
    if not preview.valid:
        raise ValueError("reconciliation preview is invalid")
    decisions = tuple(
        decision
        for decision in preview.plan.decisions
        if decision.reason.value != "no_change"
    )
    items = [
        OutcomeItem(
            decision.reason.value,
            _ITEM_VOCABULARY[decision.reason.value][0],
            decision.address.absolute,
            _ITEM_VOCABULARY[decision.reason.value][1],
            None if decision.source_path is None else decision.source_path.as_posix(),
            decision.conflict_paths,
        )
        for decision in decisions
    ]
    if len(decisions) != len(preview.plan.decisions):
        items.append(OutcomeItem("no_change", "info", None, "no managed change"))
    items.extend(preview.findings)
    if preview.plan.blocked:
        items.append(
            OutcomeItem(
                "reconciliation_blocked",
                "blocking",
                None,
                "reconciliation blocked",
            )
        )
    active_sources = tuple(
        (source.relative_path, source.source)
        for source in preview.snapshot.module.sources
        if source.active
    )
    return CommandOutcome(
        command="reconcile",
        changed=bool(preview.changed_paths),
        blocked=preview.plan.blocked,
        summary="reconciliation complete",
        items=tuple(items),
        input_digests=(
            ("active_source", digest_active_source(active_sources)),
            ("controller", preview.snapshot.controller_digest),
            ("controller_objects", digest_controller_objects(preview.snapshot.objects)),
            (
                "provider_schema",
                digest_provider_schema(
                    preview.snapshot.schema.resources, preview.snapshot.schema.data_sources
                ),
            ),
        ),
        payload=freeze_value(
            {
                "changed_paths": [path.as_posix() for path in preview.changed_paths],
                "candidate_digests": [
                    [path.as_posix(), digest]
                    for path, digest in preview.candidate_digests
                ],
            }
        ),
    )


def emit_output(
    outcome: CommandOutcome,
    *,
    format: Literal["human", "json"],
    output: str,
    stdout: IO[str],
    owner_root: Path,
) -> None:
    """Emit one rendered outcome to stdout or one private, atomic receipt file."""
    if format == "human":
        rendered = render_human(outcome)
    elif format == "json":
        rendered = render_json(outcome).decode("ascii")
    else:
        raise ValueError("unsupported output format")
    if output == "-":
        try:
            written = stdout.write(rendered)
        except OSError as exc:
            raise UbitofuError("receipt output write failed") from exc
        if written != len(rendered):
            raise UbitofuError("receipt output write failed")
        return
    _write_receipt_file(Path(output), rendered.encode("utf-8"), owner_root=owner_root)


def read_receipt_file(path: Path, *, owner_root: Path) -> bytes:
    """Read one bounded private receipt without following special files."""
    destination = path if path.is_absolute() else Path.cwd() / path
    owner = owner_root.resolve(strict=True).lstat()
    if stat.S_ISLNK(owner.st_mode) or not stat.S_ISDIR(owner.st_mode):
        raise _unsafe_receipt(
            "input", destination, owner_root, "workdir", "type", owner_uid=owner.st_uid
        )
    parents = _capture_output_parents(
        destination.parent, direction="input", receipt=destination, owner_uid=owner.st_uid
    )

    def unsafe(problem: ReceiptPathProblem, found: int = 0) -> ReceiptPathError:
        return _unsafe_receipt(
            "input", destination, destination, "receipt", problem,
            owner_uid=owner.st_uid, found=found,
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(destination, flags)
    except OSError as exc:
        # O_NOFOLLOW refuses a symlink with ELOOP.
        raise unsafe("symlink" if exc.errno == errno.ELOOP else "unreadable") from exc
    try:
        before = _file_facts(os.fstat(fd))
        if not stat.S_ISREG(before.mode):
            raise unsafe("type")
        if before.uid != owner.st_uid:
            raise unsafe("owner", before.uid)
        if stat.S_IMODE(before.mode) != 0o600:
            raise unsafe("mode", stat.S_IMODE(before.mode))
        if before.size <= 0 or before.size > _MAX_RECEIPT_BYTES:
            raise unsafe("size", before.size)
        chunks: list[bytes] = []
        remaining = _MAX_RECEIPT_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        after = _file_facts(os.fstat(fd))
    except OSError as exc:
        raise unsafe("unreadable") from exc
    finally:
        os.close(fd)
    try:
        reopened = _file_facts(os.lstat(destination))
    except OSError as exc:
        raise unsafe("changed") from exc
    if before != after or before != reopened or len(content) != before.size:
        raise unsafe("changed")
    for parent, expected in parents:
        try:
            actual = _directory_facts(os.lstat(parent))
        except OSError as exc:
            raise _unsafe_receipt(
                "input", destination, parent, "parent", "changed", owner_uid=owner.st_uid
            ) from exc
        if actual != expected:
            raise _unsafe_receipt(
                "input", destination, parent, "parent", "changed", owner_uid=owner.st_uid
            )
    return content


def _unsafe_receipt(
    direction: Literal["input", "output"],
    receipt: Path,
    path: Path,
    component: ReceiptPathComponent,
    problem: ReceiptPathProblem,
    *,
    owner_uid: int,
    found: int = 0,
) -> ReceiptPathError:
    return ReceiptPathError(
        direction,
        str(receipt),
        str(path),
        component=component,
        owner_uid=owner_uid,
        problem=problem,
        found=found,
    )


def _receipt_document(envelope: ReceiptEnvelope) -> dict[str, object]:
    outcome = envelope.outcome
    return {
        "outcome": {
            "blocked": outcome.blocked,
            "changed": outcome.changed,
            "command": outcome.command,
            "input_digests": [list(item) for item in outcome.input_digests],
            "items": [
                {
                    "address": item.address,
                    "message": item.message,
                    "reason_code": item.reason_code,
                    "severity": item.severity,
                    "source_path": item.source_path,
                    "attribute_paths": [list(path) for path in item.attribute_paths],
                    "subject": None
                    if item.subject is None
                    else {
                        "kind": item.subject.kind,
                        "identifier": item.subject.identifier,
                    },
                }
                for item in outcome.items
            ],
            "payload": None if outcome.payload is None else _thaw(outcome.payload),
            "summary": outcome.summary,
        },
        "schema": envelope.schema,
        "version": envelope.version,
    }


def _decode_outcome(value: object) -> CommandOutcome:
    if not isinstance(value, dict):
        raise UbitofuError("invalid receipt")
    required = {"command", "changed", "blocked", "items", "input_digests", "payload"}
    if not required.issubset(value):
        raise UbitofuError("invalid receipt")
    command = value["command"]
    changed = value["changed"]
    blocked = value["blocked"]
    items_value = value["items"]
    digests_value = value["input_digests"]
    payload = value["payload"]
    if (
        not isinstance(command, str)
        or not isinstance(changed, bool)
        or not isinstance(blocked, bool)
        or not isinstance(items_value, list)
        or not isinstance(digests_value, list)
    ):
        raise UbitofuError("invalid receipt")
    try:
        items = tuple(_decode_item(item) for item in items_value)
        digests = tuple(_decode_digest(item) for item in digests_value)
        frozen_payload = None if payload is None else freeze_value(payload)
        summary = value.get("summary", _command_profile(command).summary)
        if not isinstance(summary, str):
            raise ValueError("invalid summary")
        return CommandOutcome(command, changed, blocked, summary, items, digests, frozen_payload)
    except (TypeError, ValueError) as exc:
        raise UbitofuError("invalid receipt") from exc


def _decode_item(value: object) -> OutcomeItem:
    if not isinstance(value, dict):
        raise ValueError("invalid item")
    required = {
        "reason_code",
        "severity",
        "address",
        "message",
        "source_path",
        "attribute_paths",
        "subject",
    }
    if not required.issubset(value):
        raise ValueError("invalid item")
    reason = value["reason_code"]
    severity = value["severity"]
    address = value["address"]
    message = value["message"]
    source_path = value["source_path"]
    attribute_paths = value["attribute_paths"]
    subject_value = value["subject"]
    if (
        not isinstance(reason, str)
        or not isinstance(severity, str)
        or address is not None
        and not isinstance(address, str)
        or not isinstance(message, str)
        or source_path is not None
        and not isinstance(source_path, str)
        or not isinstance(attribute_paths, list)
    ):
        raise ValueError("invalid item")
    subject: OutcomeSubject | None = None
    if subject_value is not None:
        if (
            not isinstance(subject_value, dict)
            or set(subject_value) != {"kind", "identifier"}
            or not isinstance(subject_value["kind"], str)
            or not isinstance(subject_value["identifier"], str)
        ):
            raise ValueError("invalid item")
        subject = OutcomeSubject(
            cast(
                Literal["endpoint", "field", "section", "resource", "object"],
                subject_value["kind"],
            ),
            subject_value["identifier"],
        )
    paths = tuple(
        tuple(path)
        for path in attribute_paths
        if isinstance(path, list)
    )
    if len(paths) != len(attribute_paths):
        raise ValueError("invalid item")
    return OutcomeItem(
        reason,
        cast(Literal["info", "warning", "blocking"], severity),
        address,
        message,
        source_path,
        paths,
        subject,
    )


def _decode_digest(value: object) -> tuple[str, str]:
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not isinstance(value[0], str)
        or not isinstance(value[1], str)
    ):
        raise ValueError("invalid digest")
    return value[0], value[1]


def _normalise_digests(
    values: tuple[tuple[str, str], ...], profile: _CommandProfile
) -> tuple[tuple[str, str], ...]:
    normalised: list[tuple[str, str]] = []
    for name, digest in values:
        if not isinstance(name, str) or not isinstance(digest, str):
            raise ValueError("invalid input digest")
        if name not in profile.digest_names:
            raise ValueError("invalid input digest")
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("invalid input digest")
        normalised.append((name, digest))
    sorted_values = tuple(sorted(normalised))
    if (
        len(sorted_values) != len(profile.digest_names)
        or {name for name, _ in sorted_values} != profile.digest_names
    ):
        raise ValueError("duplicate input digest")
    return sorted_values


def _item_sort_key(item: OutcomeItem) -> tuple[str, str, str, str, str, str, str]:
    return (
        item.reason_code,
        item.address or "",
        item.source_path or "",
        repr(item.attribute_paths),
        "" if item.subject is None else f"{item.subject.kind}:{item.subject.identifier}",
        item.severity,
        item.message,
    )


def opaque_reference(identity: str | bytes) -> str:
    """Return an opaque public reference for one raw resource or subsystem identity."""
    if isinstance(identity, str):
        raw = identity.encode("utf-8")
    elif isinstance(identity, bytes):
        raw = identity
    else:
        raise ValueError("invalid opaque reference identity")
    if not raw:
        raise ValueError("invalid opaque reference identity")
    return "ref-" + _framed_digest(b"dev.ubitofu.public-reference.v1", [(b"identity", raw)])


def _command_profile(command: str) -> _CommandProfile:
    profile = COMMAND_PROFILES.get(command)
    if profile is None:
        raise ValueError("unsupported public outcome command")
    return profile


def _validate_reference(value: str | None) -> None:
    if value is None:
        return
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("invalid public outcome reference")
    if _OPAQUE_REFERENCE.fullmatch(value) is not None:
        return
    from .reconcile_model import parse_opentofu_address  # noqa: PLC0415

    try:
        parse_opentofu_address(value)
    except ValueError as exc:
        raise ValueError("invalid public outcome reference") from exc


def _validate_source_path(value: str | None) -> None:
    if value is None:
        return
    if not isinstance(value, str) or len(value) > 240:
        raise ValueError("invalid public source path")
    path = PurePosixPath(value)
    _validate_relative_path(path)
    if path.as_posix() != value or not value.endswith((".tf", ".tofu", ".tf.json", ".tofu.json")):
        raise ValueError("invalid public source path")


def _render_rekey(payload: FrozenValue | None) -> list[str]:
    values = cast(dict[str, object], _thaw(payload))  # noqa: E501  # pragma: no mutate — equivalent: cast does nothing at runtime
    lines: list[str] = []
    for title, name, row_format in _REKEY_SECTIONS:
        rows = cast(list[dict[str, object]], values[name])  # noqa: E501  # pragma: no mutate — equivalent: cast does nothing at runtime
        if rows:
            lines.append(title)
        for row in rows:
            reason = row.get("reason")
            suffix = "" if reason is None else f" ({reason})"
            lines.append("  " + row_format.format(**row) + suffix)
    deferred = cast(list[str], values["deferred"])  # noqa: E501  # pragma: no mutate — equivalent: cast does nothing at runtime
    if deferred:
        lines.append("Not planned until the refused objects are imported again:")
        lines.extend(f"  {address}" for address in deferred)
    steps = cast(list[list[str]], values["steps"])  # noqa: E501  # pragma: no mutate — equivalent: cast does nothing at runtime
    if steps:
        lines.append(
            "Then run, in order:"
            if values["written"]
            else "Run again with --write, then run, in order:"
        )
        lines.extend("  " + shlex.join(step) for step in steps)
        lines.append("The last plan must report no changes.")
    return lines


def _render_attribute_path(path: tuple[str | int, ...]) -> str:
    rendered = ""
    for segment in path:
        if segment == "*":
            rendered += "[*]"
        elif isinstance(segment, int):
            rendered += f"[{segment}]"
        else:
            rendered += ("." if rendered else "") + segment
    return rendered


def _validate_payload(
    command: str, profile: _CommandProfile, payload: FrozenValue | None
) -> FrozenValue | None:
    if profile.payload_kind == "none":
        if payload is not None:
            raise ValueError("unsupported public outcome payload")
        return None
    if payload is None or not isinstance(payload, FrozenObject):
        raise ValueError("unsupported public outcome payload")
    if profile.payload_kind == "preview":
        return _validate_preview_payload(payload, command=command)
    if profile.payload_kind == "rekey":
        return _validate_rekey_payload(payload)
    return _validate_health_payload(payload)


def _validate_preview_payload(payload: FrozenObject, *, command: str) -> FrozenValue:
    values = dict(payload.items)
    if set(values) != {"changed_paths", "candidate_digests"} or len(values) != 2:
        raise ValueError("unsupported public outcome payload")
    paths = values["changed_paths"]
    if not isinstance(paths, tuple):
        raise ValueError("unsupported public outcome payload")
    canonical_paths: list[str] = []
    for path in paths:
        if not isinstance(path, str):
            raise ValueError("unsupported public outcome payload")
        relative = PurePosixPath(path)
        _validate_relative_path(relative)
        hcl_path = path.endswith((".tf", ".tofu", ".tf.json"))
        coverage_path = command == "generate" and path == "COVERAGE.md"
        if relative.as_posix() != path or not (hcl_path or coverage_path):
            raise ValueError("unsupported public outcome payload")
        canonical_paths.append(path)
    if len(set(canonical_paths)) != len(canonical_paths):
        raise ValueError("duplicate changed path")
    candidate_values = values["candidate_digests"]
    if not isinstance(candidate_values, tuple):
        raise ValueError("unsupported public outcome payload")
    candidates: list[tuple[str, str | None]] = []
    for candidate in candidate_values:
        if not isinstance(candidate, tuple) or len(candidate) != 2:
            raise ValueError("unsupported public outcome payload")
        path, digest = candidate
        if not isinstance(path, str) or digest is not None and not isinstance(digest, str):
            raise ValueError("unsupported public outcome payload")
        if path not in canonical_paths or digest is not None and not _is_digest(digest):
            raise ValueError("unsupported public outcome payload")
        candidates.append((path, digest))
    if len({path for path, _ in candidates}) != len(candidates):
        raise ValueError("duplicate candidate digest")
    if {path for path, _ in candidates} != set(canonical_paths):
        raise ValueError("candidate paths do not match changed paths")
    return freeze_value(
        {
            "changed_paths": sorted(canonical_paths),
            "candidate_digests": [list(candidate) for candidate in sorted(candidates)],
        }
    )


def _validate_rekey_payload(payload: FrozenObject) -> FrozenValue:
    values = dict(payload.items)
    if set(values) != {*_REKEY_ROWS, "deferred", "steps", "written", *_PREVIEW_KEYS}:
        raise ValueError("unsupported public outcome payload")
    previewed = FrozenObject(tuple((key, values[key]) for key in sorted(_PREVIEW_KEYS)))
    preview = _validate_preview_payload(previewed, command="rekey")  # noqa: E501  # pragma: no mutate — equivalent: respelling "rekey", since the preview validator only reads its command to admit generate's COVERAGE.md; this also hides dropping previewed, which test_rekey_payload_keeps_every_row_and_sorts_preview_paths covers
    for name, columns in _REKEY_ROWS.items():
        rows = values[name]
        if not isinstance(rows, tuple):
            raise ValueError("unsupported public outcome payload")
        for row in rows:
            if not isinstance(row, FrozenObject) or {key for key, _ in row.items} != set(columns):
                raise ValueError("unsupported public outcome payload")
            if any(
                isinstance(item, bool) or not isinstance(item, columns[key])
                for key, item in row.items
            ):
                raise ValueError("unsupported public outcome payload")
    deferred = values["deferred"]
    steps = values["steps"]
    if (
        not isinstance(deferred, tuple)
        or not all(isinstance(address, str) for address in deferred)
        or not isinstance(steps, tuple)
        or not all(
            isinstance(step, tuple) and step and all(isinstance(part, str) for part in step)
            for step in steps
        )
        or not isinstance(values["written"], bool)
    ):
        raise ValueError("unsupported public outcome payload")
    assert isinstance(preview, FrozenObject)
    return FrozenObject(tuple(sorted({**values, **dict(preview.items)}.items())))


def _is_digest(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)


def _validate_health_payload(payload: FrozenObject) -> FrozenValue:
    values = dict(payload.items)
    if set(values) != {"subsystems"} or len(values) != 1:
        raise ValueError("unsupported public outcome payload")
    subsystems = values["subsystems"]
    if not isinstance(subsystems, tuple):
        raise ValueError("unsupported public outcome payload")
    normalized: list[tuple[str, str, int]] = []
    for subsystem in subsystems:
        if not isinstance(subsystem, FrozenObject):
            raise ValueError("unsupported public outcome payload")
        fields = dict(subsystem.items)
        if set(fields) != {"ref", "status", "rank"} or len(fields) != 3:
            raise ValueError("unsupported public outcome payload")
        reference = fields["ref"]
        status = fields["status"]
        rank = fields["rank"]
        if not isinstance(reference, str):
            raise ValueError("unsupported public outcome payload")
        _validate_reference(reference)
        if not isinstance(status, str) or not isinstance(rank, int) or isinstance(rank, bool):
            raise ValueError("unsupported public outcome payload")
        if HEALTH_RANKS.get(status) != rank:
            raise ValueError("unsupported public outcome payload")
        normalized.append((reference, status, rank))
    if len({reference for reference, _, _ in normalized}) != len(normalized):
        raise ValueError("duplicate health subsystem")
    return freeze_value(
        {
            "subsystems": [
                {"ref": reference, "status": status, "rank": rank}
                for reference, status, rank in sorted(normalized)
            ]
        }
    )


def _preview_changed_paths(payload: FrozenValue | None) -> tuple[str, ...]:
    """Return the already-validated, canonical paths in a preview payload."""
    if not isinstance(payload, FrozenObject):
        raise ValueError("unsupported public outcome payload")
    values = dict(payload.items)
    changed_paths = values.get("changed_paths")
    if not isinstance(changed_paths, tuple) or not all(
        isinstance(path, str) for path in changed_paths
    ):
        raise ValueError("unsupported public outcome payload")
    return cast(tuple[str, ...], changed_paths)


def _thaw(value: FrozenValue) -> object:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, FrozenObject):
        return {key: _thaw(item) for key, item in value.items}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    raise ValueError("unsupported frozen value")


def _canonical_json(value: object) -> bytes:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return encoded.encode("ascii") + b"\n"


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate JSON object key")
        document[key] = value
    return document


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"unsupported JSON constant: {value}")


def _framed_digest(domain: bytes, entries: list[tuple[bytes, bytes]]) -> str:
    digest = hashlib.sha256()
    _frame(digest, domain)
    for key, value in entries:
        _frame(digest, key)
        _frame(digest, value)
    return digest.hexdigest()


def _frame(digest: hashlib._Hash, value: bytes) -> None:
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def _validate_relative_path(path: PurePosixPath) -> None:
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("invalid active source path")


def _validate_receipt_shape(value: object, *, depth: int = 0, count: int = 0) -> int:
    if depth > _MAX_RECEIPT_DEPTH:
        raise ValueError("receipt is too deeply nested")
    count += 1
    if count > _MAX_RECEIPT_VALUES:
        raise ValueError("receipt has too many values")
    if isinstance(value, str):
        if len(value) > _MAX_RECEIPT_STRING:
            raise ValueError("receipt string is too long")
        return count
    if value is None or isinstance(value, bool | int | float):
        return count
    if isinstance(value, list):
        for item in value:
            count = _validate_receipt_shape(item, depth=depth + 1, count=count)
        return count
    if isinstance(value, dict):
        for key, item in value.items():
            if len(key) > _MAX_RECEIPT_STRING:
                raise ValueError("receipt key is too long")
            count = _validate_receipt_shape(item, depth=depth + 1, count=count)
        return count
    raise ValueError("unsupported receipt value")


def _write_receipt_file(destination: Path, content: bytes, *, owner_root: Path) -> None:
    try:
        target = _capture_output_target(destination, owner_root=owner_root)
        temporary = target.destination.with_name(
            f".{target.destination.name}.ubitofu-{uuid.uuid4().hex}.tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600)
        try:
            _write_all(fd, content)
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        _recheck_output_target(target)
        os.replace(temporary, target.destination)
        _fsync_directory(target.destination.parent)
    except UbitofuError:
        raise
    except OSError as exc:
        raise UbitofuError("receipt output write failed") from exc
    finally:
        try:
            if "temporary" in locals() and os.path.lexists(temporary):
                os.unlink(temporary)
        except OSError:
            pass


def _capture_output_target(destination: Path, *, owner_root: Path) -> _OutputTarget:
    absolute = destination if destination.is_absolute() else Path.cwd() / destination
    owner_uid = _owner_uid(owner_root, receipt=absolute)
    parents = _capture_output_parents(
        absolute.parent, direction="output", receipt=absolute, owner_uid=owner_uid
    )
    try:
        entry = os.lstat(absolute)
    except FileNotFoundError:
        return _OutputTarget(absolute, owner_uid, None, parents)
    facts = _file_facts(entry)
    _validate_output_file(facts, owner_uid, absolute)
    return _OutputTarget(absolute, owner_uid, facts, parents)


def _capture_output_parents(
    parent: Path,
    *,
    direction: Literal["input", "output"],
    receipt: Path,
    owner_uid: int,
) -> tuple[tuple[Path, _DirectoryFacts], ...]:
    """Record every parent of a receipt path, refusing a symlink anywhere.

    On macOS /tmp is a symlink to /private/tmp, so the error names the parent
    and how to pass the path resolved.
    """
    parents: list[tuple[Path, _DirectoryFacts]] = []
    current = parent
    while True:
        try:
            entry = os.lstat(current)
        except OSError as exc:
            raise _unsafe_receipt(
                direction, receipt, current, "parent", "unreadable", owner_uid=owner_uid
            ) from exc
        facts = _directory_facts(entry)
        if stat.S_ISLNK(facts.mode):
            raise _unsafe_receipt(
                direction, receipt, current, "parent", "symlink", owner_uid=owner_uid
            )
        if not stat.S_ISDIR(facts.mode):
            raise _unsafe_receipt(
                direction, receipt, current, "parent", "type", owner_uid=owner_uid
            )
        parents.append((current, facts))
        if current.parent == current:
            return tuple(parents)
        current = current.parent


def _recheck_output_target(target: _OutputTarget) -> None:
    for path, expected in target.parents:
        try:
            actual = _directory_facts(os.lstat(path))
        except OSError as exc:
            raise _unsafe_receipt(
                "output", target.destination, path, "parent", "changed",
                owner_uid=target.owner_uid,
            ) from exc
        if actual != expected or stat.S_ISLNK(actual.mode) or not stat.S_ISDIR(actual.mode):
            raise _unsafe_receipt(
                "output", target.destination, path, "parent", "changed",
                owner_uid=target.owner_uid,
            )
    try:
        actual_file = _file_facts(os.lstat(target.destination))
    except FileNotFoundError:
        actual_file = None
    if actual_file != target.destination_facts:
        raise _unsafe_receipt(
            "output", target.destination, target.destination, "receipt", "changed",
            owner_uid=target.owner_uid,
        )
    if actual_file is not None:
        _validate_output_file(actual_file, target.owner_uid, target.destination)  # noqa: E501  # pragma: no mutate — equivalent: the facts equal the ones validated at capture with the same owner, so no argument mutation can raise


def _file_facts(entry: os.stat_result) -> _FileFacts:
    return _FileFacts(
        entry.st_dev,
        entry.st_ino,
        entry.st_mode,
        entry.st_uid,
        entry.st_size,
        entry.st_mtime_ns,
    )


def _directory_facts(entry: os.stat_result) -> _DirectoryFacts:
    return _DirectoryFacts(entry.st_dev, entry.st_ino, entry.st_mode, entry.st_uid)


def _validate_output_file(facts: _FileFacts, owner_uid: int, destination: Path) -> None:
    def unsafe(problem: ReceiptPathProblem, found: int = 0) -> ReceiptPathError:
        return _unsafe_receipt(
            "output", destination, destination, "receipt", problem,
            owner_uid=owner_uid, found=found,
        )

    if stat.S_ISLNK(facts.mode):
        raise unsafe("symlink")
    if not stat.S_ISREG(facts.mode):
        raise unsafe("type")
    if facts.uid != owner_uid:
        raise unsafe("owner", facts.uid)


def _owner_uid(owner_root: Path, *, receipt: Path) -> int:
    worktree = owner_root.resolve(strict=True).lstat()
    if stat.S_ISLNK(worktree.st_mode) or not stat.S_ISDIR(worktree.st_mode):
        raise _unsafe_receipt(
            "output", receipt, owner_root, "workdir", "type", owner_uid=worktree.st_uid
        )
    return worktree.st_uid


def _write_all(fd: int, content: bytes) -> None:
    view = memoryview(content)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short receipt write")
        view = view[written:]


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
