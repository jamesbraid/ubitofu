# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Typed operational failures whose public rendering never includes raw input.

The one exception is what OpenTofu said when it failed: its diagnostic
summaries, with every secret-looking environment value removed, a few short
lines at most. Without them an operator sees only that tofu failed.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

_SAFE_TOKEN = re.compile(r"^[a-zA-Z0-9_./{}:-]{1,120}$")
_SAFE_REASONS = frozenset(
    {
        "authentication failed",
        "controller request failed",
        "endpoint unavailable",
        "execution failed",
        "forbidden command",
        "invalid collection envelope",
        "invalid document",
        "malformed JSON",
        "missing field",
        "plan reported errors",
        "rate limited",
        "run tofu init before retrying",
        "server error",
        "unsupported format version",
    }
)


class UbitofuError(RuntimeError):
    """Expected operational failure with safe operator context."""

    def __str__(self) -> str:
        return render_safe_error(self)


@dataclass(init=False)
class TofuExecutionError(UbitofuError):
    command: str
    exit_code: int
    reason: str
    # What tofu said, already through tofu_diagnostics.
    detail: tuple[str, ...]

    def __init__(
        self, command: str, exit_code: int, reason: str, detail: tuple[str, ...] = ()
    ) -> None:
        RuntimeError.__init__(self)
        object.__setattr__(self, "command", command)
        object.__setattr__(self, "exit_code", exit_code)
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "detail", detail)


ControlPathProblem = Literal["unreadable", "symlink", "type", "owner", "mode"]


@dataclass(init=False)
class RuntimeControlPathError(UbitofuError):
    """A private runtime path ubitofu did not leave as it must be.

    *path* is relative to the workdir. *problem* says which check failed and
    *found* holds the offending owner uid or permission bits.
    """

    path: str
    directory: bool
    owner_uid: int
    problem: ControlPathProblem
    found: int

    def __init__(
        self,
        path: str,
        *,
        directory: bool,
        owner_uid: int,
        problem: ControlPathProblem,
        found: int = 0,
    ) -> None:
        RuntimeError.__init__(self)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "directory", directory)
        object.__setattr__(self, "owner_uid", owner_uid)
        object.__setattr__(self, "problem", problem)
        object.__setattr__(self, "found", found)


ReceiptPathProblem = Literal[
    "unreadable", "symlink", "type", "owner", "mode", "size", "changed"
]
ReceiptPathComponent = Literal["receipt", "parent", "workdir"]


@dataclass(init=False)
class ReceiptPathError(UbitofuError):
    """A receipt path ubitofu refuses to write or read through.

    *receipt* is the absolute receipt path. *path* is the component that
    failed: the receipt itself, one of its parent directories or the workdir,
    as *component* says. *problem* says which check failed and *found* holds
    the offending owner uid, permission bits or size.
    """

    direction: Literal["input", "output"]
    receipt: str
    path: str
    component: ReceiptPathComponent
    owner_uid: int
    problem: ReceiptPathProblem
    found: int

    def __init__(
        self,
        direction: Literal["input", "output"],
        receipt: str,
        path: str,
        *,
        component: ReceiptPathComponent,
        owner_uid: int,
        problem: ReceiptPathProblem,
        found: int = 0,
    ) -> None:
        RuntimeError.__init__(self)
        object.__setattr__(self, "direction", direction)
        object.__setattr__(self, "receipt", receipt)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "component", component)
        object.__setattr__(self, "owner_uid", owner_uid)
        object.__setattr__(self, "problem", problem)
        object.__setattr__(self, "found", found)


@dataclass(init=False)
class ExternalDocumentError(UbitofuError):
    kind: str
    field: str
    reason: str

    def __init__(self, kind: str, field: str, reason: str) -> None:
        RuntimeError.__init__(self)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "field", field)
        object.__setattr__(self, "reason", reason)


@dataclass(init=False)
class ControllerResponseError(UbitofuError):
    endpoint_id: str
    status: int | None
    reason: str

    def __init__(self, endpoint_id: str, status: int | None, reason: str) -> None:
        RuntimeError.__init__(self)
        object.__setattr__(self, "endpoint_id", endpoint_id)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "reason", reason)


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_URL_USERINFO = re.compile(r"(?<=://)[^/@\s]+@")
# Environment variables whose values tofu may hold and must never echo: every
# input variable, and anything named like a credential, such as the
# controller API key the provider reads.
_SECRET_NAME = re.compile(r"^TF_VAR_|KEY|PASS|TOKEN|SECRET|CREDENTIAL|AUTH", re.IGNORECASE)
_DETAIL_LINES = 3
_DETAIL_CHARS = 200


def tofu_diagnostics(stderr: str, environ: Mapping[str, str]) -> tuple[str, ...]:
    """Reduce tofu's stderr to the summaries of its errors, safe to print.

    A diagnostic's summary names what failed; its body may quote
    configuration or controller values, so only summaries are kept. Output
    with no diagnostic, such as a JSON rendering failure, keeps its last line.
    The values of secret-looking environment variables are removed wherever
    they appear, and so are credentials in URLs.
    """
    lines = [
        _ANSI.sub("", line).strip(" \t\r│╷╵") for line in stderr.splitlines()
    ]
    lines = [line for line in lines if line]
    summaries = [line.removeprefix("Error: ") for line in lines if line.startswith("Error: ")]
    kept: list[str] = []
    for line in summaries or lines[-1:]:
        if line not in kept:
            kept.append(line)
    secrets = sorted(
        (
            value
            for name, value in environ.items()
            if _SECRET_NAME.search(name) and len(value) >= 4
        ),
        key=len,
        reverse=True,
    )
    redacted = []
    for line in kept:
        for value in secrets:
            line = line.replace(value, "[redacted]")
        redacted.append(_URL_USERINFO.sub("[redacted]@", line))
    return tuple(redacted)


def _detail(lines: tuple[str, ...]) -> str:
    bounded = [
        _CONTROL.sub(" ", line)[:_DETAIL_CHARS] for line in lines[:_DETAIL_LINES]
    ]
    return "".join(f"; {line}" for line in bounded)


def _control_path(error: RuntimeControlPathError) -> str:
    path = _token(error.path, ".ubitofu")
    kind, mode = ("directory", 0o700) if error.directory else ("file", 0o600)
    expected = (
        f"expected a {kind} with mode {mode:o} owned by uid {error.owner_uid}, "
        "the workdir owner"
    )
    found, fix = {
        "unreadable": ("cannot be read", "check the permissions of its parent"),
        "symlink": ("found a symlink", "move it aside and rerun"),
        "type": (f"found something other than a {kind}", "move it aside and rerun"),
        "owner": (f"found owner uid {error.found}", f"run `chown {error.owner_uid} {path}`"),
        "mode": (f"found mode {error.found:o}", f"run `chmod {mode:o} {path}`"),
    }[error.problem]
    return (
        f"unsafe runtime control path {path}: {found}, {expected}; {fix}. "
        ".ubitofu holds private runtime state; do not track it in version control"
    )


def _receipt_path(error: ReceiptPathError) -> str:
    receipt = PurePosixPath(error.receipt)
    shown = _token(error.receipt, "(path not shown)")
    path = _token(error.path, "(path not shown)")
    # The fix for a symlinked parent spells the path to pass; placeholders
    # stand in for anything unsafe to print.
    resolved = (
        f"$(realpath {_token(receipt.parent.as_posix(), 'DIR')})/{_token(receipt.name, 'FILE')}"
    )
    doing = "reading" if error.direction == "input" else "writing"
    if error.component == "workdir":
        found = f"workdir {path} is not a directory"
        fix = "run ubitofu from the module directory"
    elif error.component == "parent":
        found, fix = {
            "unreadable": (
                f"parent directory {path} is missing or cannot be read",
                "create it or check its permissions",
            ),
            "symlink": (
                f"parent directory {path} is a symlink, and receipt paths never follow one",
                f"pass the path with symlinks resolved, such as `{resolved}`",
            ),
            "type": (
                f"parent {path} is not a directory",
                "pass a path inside a directory",
            ),
            "changed": (
                f"parent directory {path} changed while ubitofu was {doing} the receipt",
                "rerun once nothing else is changing it",
            ),
        }[error.problem]
    else:
        found, fix = {
            "unreadable": (
                "it is missing or cannot be read",
                "check the path and its permissions",
            ),
            "symlink": (
                "it is a symlink",
                "remove the symlink or pass the path it points to",
            ),
            "type": (
                "it is not a regular file",
                "pass the path of a regular file",
            ),
            "owner": (
                f"it is owned by uid {error.found}, not uid {error.owner_uid}, "
                "the workdir owner",
                f"run `chown {error.owner_uid} {path}`",
            ),
            "mode": (
                f"it has mode {error.found:o}, not 600",
                f"run `chmod 600 {path}`",
            ),
            "size": (
                "it is empty"
                if error.found == 0
                else f"it is {error.found} bytes, larger than any receipt",
                "pass a receipt ubitofu wrote",
            ),
            "changed": (
                f"it changed while ubitofu was {doing} it",
                "rerun once nothing else is changing it",
            ),
        }[error.problem]
    return f"unsafe receipt {error.direction} {shown}: {found}; {fix}"


def _token(value: str, fallback: str) -> str:
    return value if _SAFE_TOKEN.fullmatch(value) else fallback


def _reason(value: str) -> str:
    return value if value in _SAFE_REASONS else "operation failed"


def render_safe_error(error: BaseException) -> str:
    """Return one bounded diagnostic built only from allowlisted typed fields."""
    if isinstance(error, TofuExecutionError):
        return (
            f"tofu {_token(error.command, 'command')} failed "
            f"(exit {error.exit_code}): {_reason(error.reason)}{_detail(error.detail)}"
        )
    if isinstance(error, RuntimeControlPathError):
        return _control_path(error)
    if isinstance(error, ReceiptPathError):
        return _receipt_path(error)
    if isinstance(error, ExternalDocumentError):
        return (
            f"invalid {_token(error.kind, 'external')} document "
            f"({_token(error.field, 'field')}): {_reason(error.reason)}"
        )
    if isinstance(error, ControllerResponseError):
        status = "no status" if error.status is None else f"HTTP {error.status}"
        return (
            f"controller {_token(error.endpoint_id, 'endpoint')} failed "
            f"({status}): {_reason(error.reason)}"
        )
    return "unexpected internal error; report it with the command that failed"
