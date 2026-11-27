# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Composition root for the public ubitofu commands."""

from __future__ import annotations

from pathlib import Path

from .config import Config
from .controller import Controller, controller_from_config
from .errors import UbitofuError
from .file_transaction import prepare_transaction
from .generate import commit_generate, generate_outcome, prepare_generate
from .health import (
    capture_health,
    compare_health,
    health_snapshot_from_receipt,
    health_snapshot_outcome,
)
from .id_migration import commit_id_migration
from .inspect import inspect_coverage
from .module_index import index_effective_module
from .outcomes import CommandOutcome, read_receipt_file, reconcile_outcome, render_json
from .plan_check import check_saved_plan
from .reconcile_planner import build_reconcile_plan
from .reconcile_renderer import ReconcilePreview, render_reconcile
from .reconcile_snapshot import collect_reconcile_snapshot
from .rekey import collect_rekey_inputs, plan_rekey, rekey_outcome
from .runtime import RuntimeSession, runtime_session
from .tofu_runner import TofuRunner


def prepare_reconcile(
    *,
    cfg: Config,
    controller: Controller,
    runner: TofuRunner,
    session: RuntimeSession,
) -> ReconcilePreview:
    """Collect, classify, and render one immutable reconciliation preview."""
    workdir = Path(cfg.workdir)
    module = index_effective_module(workdir=workdir)
    snapshot = collect_reconcile_snapshot(
        controller=controller,
        runner=runner,
        module=module,
        session=session,
    )
    plan = build_reconcile_plan(snapshot)
    return render_reconcile(snapshot=snapshot, plan=plan)


def run_generate(*, cfg: Config) -> CommandOutcome:
    """Generate and commit one complete adoption preview under one lock."""
    workdir = Path(cfg.workdir)
    with runtime_session(workdir) as session:
        controller = controller_from_config(cfg)
        try:
            runner = TofuRunner(workdir=session.workdir)
            preview = prepare_generate(
                cfg=cfg,
                controller=controller,
                runner=runner,
                session=session,
            )
            if not preview.blocked:
                commit_generate(session=session, preview=preview)
            return generate_outcome(preview)
        finally:
            controller.close()


def run_reconcile(*, cfg: Config, dry_run: bool) -> CommandOutcome:
    """Render one preview and optionally commit that exact candidate set."""
    workdir = Path(cfg.workdir)
    with runtime_session(
        workdir,
        recovery="block" if dry_run else "recover",
    ) as session:
        controller = controller_from_config(cfg)
        try:
            runner = TofuRunner(
                workdir=session.workdir,
                plan_path=session.plan_path,
            )
            preview = prepare_reconcile(
                cfg=cfg,
                controller=controller,
                runner=runner,
                session=session,
            )
            if not preview.valid:
                raise UbitofuError("reconciliation rendering failed")
            outcome = reconcile_outcome(preview)
            if preview.plan.blocked or dry_run:
                return outcome
            transaction = prepare_transaction(
                workdir=session.workdir,
                files=preview.files,
            )
            transaction.commit()
            return outcome
        finally:
            controller.close()


def run_rekey(*, cfg: Config, write: bool) -> CommandOutcome:
    """Plan the id migration and, only with *write*, commit its HCL rewrite."""
    workdir = Path(cfg.workdir)
    with runtime_session(
        workdir,
        recovery="recover" if write else "block",
    ) as session:
        controller = controller_from_config(cfg)
        try:
            runner = TofuRunner(
                workdir=session.workdir,
                plan_path=session.plan_path,
            )
            preview = plan_rekey(
                collect_rekey_inputs(
                    controller=controller, runner=runner, workdir=session.workdir
                )
            )
            commit = write and not preview.blocked and bool(preview.candidates)
            outcome = rekey_outcome(preview, written=commit)
            # The receipt is the only list of what changed, so it must render
            # before the HCL does.
            render_json(outcome)
            if commit:
                assert preview.migration is not None
                commit_id_migration(session=session, plan=preview.migration)
            return outcome
        finally:
            controller.close()


def run_check(*, cfg: Config, plan_path: Path) -> CommandOutcome:
    """Check one supplied saved plan while holding the workdir lock."""
    workdir = Path(cfg.workdir)
    with runtime_session(workdir, recovery="block") as session:
        controller = controller_from_config(cfg)
        try:
            return check_saved_plan(
                cfg=cfg,
                plan_path=plan_path,
                controller=controller,
                runner=TofuRunner(workdir=session.workdir),
            )
        finally:
            controller.close()


def run_inspect(*, cfg: Config) -> CommandOutcome:
    """Inspect controller/provider coverage without mutating the worktree."""
    controller = controller_from_config(cfg)
    try:
        return inspect_coverage(
            cfg=cfg,
            controller=controller,
            runner=TofuRunner(workdir=Path(cfg.workdir)),
        )
    finally:
        controller.close()


def run_health_snapshot(*, cfg: Config) -> CommandOutcome:
    """Capture one typed controller health baseline."""
    controller = controller_from_config(cfg)
    try:
        return health_snapshot_outcome(capture_health(controller))
    finally:
        controller.close()


def run_health_compare(*, cfg: Config, before_path: Path) -> CommandOutcome:
    """Compare current health with one supplied private baseline receipt."""
    before = health_snapshot_from_receipt(
        read_receipt_file(before_path, owner_root=Path(cfg.workdir))
    )
    controller = controller_from_config(cfg)
    try:
        return compare_health(before, capture_health(controller))
    finally:
        controller.close()
