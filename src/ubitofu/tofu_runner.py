# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import json
import os
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from .errors import ExternalDocumentError, TofuExecutionError, tofu_diagnostics
from .tofu_json import PlanDiagnostic, parse_plan_diagnostics, validate_document_header

# Guard by MUTATION, not by "not-plan". Read-only inspection (show, state
# list/show/pull, providers schema, output) is allowed — incremental mode needs it.
FORBIDDEN_COMMANDS = frozenset(
    {"apply", "destroy", "import", "taint", "untaint", "force-unlock", "refresh"}
)  # refresh writes state
FORBIDDEN_STATE_SUBCOMMANDS = frozenset({"rm", "mv", "replace-provider", "push"})
FORBIDDEN_WORKSPACE_SUBCOMMANDS = frozenset({"delete", "new"})


@dataclass
class TofuRunner:
    workdir: Path
    binary: str = "tofu"
    _runner: Callable[..., subprocess.CompletedProcess[str]] = field(default=subprocess.run)
    plan_path: Path | None = None

    def _guard(self, args: list[str]) -> None:
        if not args:
            return
        cmd = args[0]
        if cmd in FORBIDDEN_COMMANDS:
            raise TofuExecutionError(cmd, 2, "forbidden command")
        if cmd == "state" and len(args) > 1 and args[1] in FORBIDDEN_STATE_SUBCOMMANDS:
            raise TofuExecutionError("state", 2, "forbidden command")
        if cmd == "workspace" and len(args) > 1 and args[1] in FORBIDDEN_WORKSPACE_SUBCOMMANDS:
            raise TofuExecutionError("workspace", 2, "forbidden command")

    def _exec(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        self._guard(args)
        return self._runner(
            [self.binary, *args],
            cwd=str(self.workdir),
            capture_output=True,
            text=True,
            umask=0o077,
        )

    @staticmethod
    def _secure_output(path: Path) -> None:
        if not os.path.lexists(path):
            return
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise TofuExecutionError("plan", 2, "unsafe output path")
        os.chmod(path, 0o600, follow_symlinks=False)

    def _run(
        self, args: list[str], *, allowed_exit_codes: frozenset[int] = frozenset({0})
    ) -> subprocess.CompletedProcess[str]:
        proc = self._exec(args)
        if proc.returncode not in allowed_exit_codes:
            raise TofuExecutionError(
                args[0],
                proc.returncode,
                "execution failed",
                tofu_diagnostics(proc.stderr or "", os.environ),
            )
        return proc

    def plan(
        self,
        *,
        out: Path | None = None,
        generate_config_out: Path | None = None,
        exclude: tuple[str, ...] = (),
    ) -> int:
        # Reconcile reads the refresh as live and resource_drift as the way
        # back to the previous run, so a plan that skipped the refresh would
        # look like a site nobody touched. TF_CLI_ARGS_plan lands before these
        # flags and the last one wins, so this outranks an inherited
        # -refresh=false.
        args = ["plan", "-input=false", "-detailed-exitcode", "-refresh=true"]
        args.extend(f"-exclude={address}" for address in exclude)
        if out is not None:
            if os.path.lexists(out):
                raise TofuExecutionError("plan", 2, "output path already exists")
            args.append(f"-out={out}")
        if generate_config_out is not None:
            if os.path.lexists(generate_config_out):
                raise TofuExecutionError("plan", 2, "output path already exists")
            args.append(f"-generate-config-out={generate_config_out}")
            try:
                result = self._run(args, allowed_exit_codes=frozenset({0, 2}))
            except TofuExecutionError:
                if out is not None:
                    self._secure_output(out)
                self._secure_output(generate_config_out)
                if generate_config_out.exists():
                    generate_config_out.unlink()
                raise
            if out is not None:
                self._secure_output(out)
            self._secure_output(generate_config_out)
            return result.returncode
        try:
            result = self._run(args, allowed_exit_codes=frozenset({0, 2}))
        except TofuExecutionError:
            if out is not None:
                self._secure_output(out)
            raise
        if out is not None:
            self._secure_output(out)
        return result.returncode

    def plan_diagnostics(
        self, *, out: Path, exclude: tuple[str, ...] = ()
    ) -> tuple[int, tuple[PlanDiagnostic, ...]]:
        """Plan with machine-readable output and return the errors that stopped it.

        A provider that refuses one object fails the whole plan, and only the
        diagnostics say which object, so exit 1 is an answer here rather than
        a failure. *exclude* plans around addresses already known to fail.
        """
        if os.path.lexists(out):
            raise TofuExecutionError("plan", 2, "output path already exists")
        args = ["plan", "-input=false", "-detailed-exitcode", "-refresh=true", "-json"]
        args.append(f"-out={out}")
        args.extend(f"-exclude={address}" for address in exclude)
        try:
            result = self._run(args, allowed_exit_codes=frozenset({0, 1, 2}))
        finally:
            self._secure_output(out)
        return result.returncode, parse_plan_diagnostics(result.stdout)

    def _json_document(
        self,
        args: list[str],
        *,
        kind: Literal["plan", "state", "provider_schema"],
    ) -> dict[str, Any]:
        proc = self._run(args)
        try:
            value: object = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ExternalDocumentError(kind, "json", "malformed JSON") from exc
        _, document = validate_document_header(value, kind=kind)
        return cast(dict[str, Any], document)

    def show_json(self, plan_file: Path) -> dict[str, Any]:
        return self._json_document(["show", "-json", str(plan_file)], kind="plan")

    def pull_state(self) -> object:
        """Read raw state, which needs no provider schema; None when there is none.

        ``show -json`` would render state through the installed provider and
        fail on anything an older provider release stored, and only a plan or
        apply upgrades it. ``state pull`` only reads.
        """
        proc = self._run(["state", "pull"])
        if not proc.stdout.strip():
            return None
        try:
            value: object = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ExternalDocumentError("state", "json", "malformed JSON") from exc
        return value

    def providers_schema(self) -> dict[str, Any]:
        return self._json_document(["providers", "schema", "-json"], kind="provider_schema")

    def is_clean(self, exit_code: int) -> bool:
        return exit_code == 0
