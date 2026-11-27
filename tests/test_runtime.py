# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import errno
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest

import ubitofu.runtime as runtime
from ubitofu.errors import RuntimeControlPathError, TofuExecutionError, UbitofuError
from ubitofu.runtime import generation_import_scaffold, runtime_session


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def _evidence_facts(path: Path) -> tuple[object, ...]:
    facts = path.lstat()
    return (
        facts.st_dev,
        facts.st_ino,
        facts.st_mode,
        facts.st_uid,
        facts.st_gid,
        facts.st_size,
        facts.st_mtime_ns,
        path.read_bytes() if path.is_file() else None,
    )


def test_runtime_session_owns_private_files_and_exact_child_cleanup(tmp_path):
    with runtime_session(tmp_path) as session:
        assert _mode(session.private_root) == 0o700
        assert _mode(session.run_root.parent) == 0o700
        assert _mode(session.run_root) == 0o700
        assert not session.plan_path.exists()
        assert not session.generated_path.exists()
        assert session.run_root.parent == session.private_root / "tmp"
        session.plan_path.write_text("private plan")
        session.plan_path.chmod(0o600)
    assert not session.run_root.exists()
    assert (tmp_path / ".ubitofu").is_dir()


def test_runtime_session_releases_lock_after_exception(tmp_path):
    with pytest.raises(RuntimeError, match="caller failure"):
        with runtime_session(tmp_path):
            raise RuntimeError("caller failure")
    with runtime_session(tmp_path):
        pass


def test_block_mode_preserves_noncanonical_transaction_residue_metadata(tmp_path):
    from ubitofu.file_metadata import inspect_file_metadata
    from ubitofu.file_transaction import prepare_transaction
    from ubitofu.reconcile_renderer import ProposedFile

    destination = tmp_path / "main.tf"
    destination.write_bytes(b"old bytes\n")
    identity = inspect_file_metadata(
        destination, relative_path=PurePosixPath("main.tf")
    ).identity
    candidate = b"new bytes\n"
    transaction = prepare_transaction(
        workdir=tmp_path,
        files=(
            ProposedFile(
                PurePosixPath("main.tf"),
                identity,
                candidate,
                hashlib.sha256(candidate).hexdigest(),
                identity.mode,
            ),
        ),
    )
    private = tmp_path / ".ubitofu"
    private.chmod(0o750)
    manifest = transaction.transaction_root / "manifest.json"
    before = (
        _evidence_facts(private),
        _evidence_facts(manifest),
        tuple(sorted(path.relative_to(private) for path in private.rglob("*"))),
    )

    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path, recovery="block"):
            pytest.fail("transaction residue reached command execution")

    after = (
        _evidence_facts(private),
        _evidence_facts(manifest),
        tuple(sorted(path.relative_to(private) for path in private.rglob("*"))),
    )
    assert after == before


def test_block_mode_preserves_noncanonical_scaffold_residue_metadata(tmp_path):
    private = tmp_path / ".ubitofu"
    temporary = private / "tmp"
    residue = temporary / ("a" * 32)
    private.mkdir(mode=0o700)
    temporary.mkdir(mode=0o700)
    residue.mkdir(mode=0o700)
    evidence = residue / ".ubitofu-manifest"
    evidence.write_bytes(b"crash evidence\n")
    evidence.chmod(0o600)
    lock = private / "lock"
    lock.write_bytes(b"lock evidence\n")
    lock.chmod(0o640)
    temporary.chmod(0o750)
    scaffold = tmp_path / "ubitofu-imports.tf"
    scaffold.write_bytes(b"published scaffold evidence\n")
    paths = (private, temporary, residue, evidence, lock, scaffold)
    before = tuple(_evidence_facts(path) for path in paths)

    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path, recovery="block"):
            pytest.fail("scaffold residue reached command execution")

    assert tuple(_evidence_facts(path) for path in paths) == before


def test_block_mode_creates_only_canonical_control_files_for_clean_first_use(tmp_path):
    with runtime_session(tmp_path, recovery="block") as session:
        assert _mode(session.private_root) == 0o700
        assert _mode(session.run_root.parent) == 0o700
        assert _mode(session.private_root / "lock") == 0o600

    assert tuple(sorted(path.name for path in (tmp_path / ".ubitofu").iterdir())) == (
        "lock",
        "tmp",
    )


def test_recovery_mode_retains_control_metadata_normalization(tmp_path):
    private = tmp_path / ".ubitofu"
    temporary = private / "tmp"
    private.mkdir(mode=0o755)
    temporary.mkdir(mode=0o755)
    lock = private / "lock"
    lock.write_bytes(b"")
    lock.chmod(0o644)

    with runtime_session(tmp_path, recovery="recover"):
        assert _mode(private) == 0o700
        assert _mode(temporary) == 0o700
        assert _mode(lock) == 0o600


def test_runtime_session_preserves_typed_operational_exception(tmp_path):
    error = TofuExecutionError("plan", 1, "execution failed")

    with pytest.raises(TofuExecutionError) as exc_info:
        with runtime_session(tmp_path):
            raise error

    assert exc_info.value is error


def test_runtime_session_excludes_another_process(tmp_path):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    first = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path)], stdout=subprocess.PIPE, text=True
    )
    assert first.stdout is not None
    assert first.stdout.readline().strip() == "locked"
    second = subprocess.run(
        [sys.executable, str(worker), str(tmp_path), "nonblocking"], capture_output=True, text=True
    )
    first.terminate()
    first.wait(timeout=5)
    assert second.returncode == 3
    assert second.stdout.strip() == "blocked"


def test_runtime_session_recovers_valid_sigkill_residue(tmp_path):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path)], stdout=subprocess.PIPE, text=True
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    process.kill()
    process.wait(timeout=5)

    with runtime_session(tmp_path) as session:
        assert list(session.run_root.parent.iterdir()) == [session.run_root]


def test_runtime_session_refuses_symlinked_or_malformed_residue(tmp_path):
    private = tmp_path / ".ubitofu"
    private.mkdir(mode=0o700)
    (private / "tmp").symlink_to(tmp_path)
    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path):
            pass
    (private / "tmp").unlink()
    residue = private / "tmp"
    residue.mkdir(mode=0o700)
    (residue / "not-a-session").mkdir(mode=0o700)
    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path):
            pass


def test_runtime_session_refuses_a_symlinked_lock_file(tmp_path):
    private = tmp_path / ".ubitofu"
    private.mkdir(mode=0o700)
    (private / "tmp").mkdir(mode=0o700)
    target = tmp_path / "outside-lock"
    target.write_text("do not touch")
    (private / "lock").symlink_to(target)

    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path):
            pass
    assert target.read_text() == "do not touch"


def test_runtime_session_leaves_malformed_child_bytes_untouched(tmp_path):
    run_root = tmp_path / ".ubitofu" / "tmp" / ("a" * 32)
    run_root.mkdir(parents=True, mode=0o700)
    expected = {
        ".ubitofu-manifest": b"tf.plan\ngenerated_stub.tf\n",
        "tf.plan": b"private plan",
        "generated_stub.tf": b"private generated stub",
        "unexpected": b"do not delete",
    }
    for name, value in expected.items():
        (run_root / name).write_bytes(value)

    with pytest.raises(UbitofuError) as exc_info:
        with runtime_session(tmp_path):
            pass

    assert (
        str(exc_info.value)
        == "unexpected internal error; rerun with local debug logging and report the command"
    )
    assert {path.name: path.read_bytes() for path in run_root.iterdir()} == expected


def test_generation_scaffold_is_private_durable_hardlink_and_cleans_root(tmp_path):
    content = b'import {\n  to = terraform_data.example\n  id = "synthetic"\n}\n'

    with runtime_session(tmp_path) as session:
        with generation_import_scaffold(session, content) as published:
            private = session.run_root / "generation-imports.tf"
            manifest = json.loads((session.run_root / ".ubitofu-manifest").read_text())
            assert published == tmp_path / "ubitofu-imports.tf"
            assert published.read_bytes() == content
            assert private.read_bytes() == content
            assert published.stat().st_ino == private.stat().st_ino
            assert published.stat().st_dev == private.stat().st_dev
            assert _mode(published) == _mode(private) == 0o600
            assert manifest["version"] == 2
            facts = manifest["scaffold"]
            assert facts["sha256"]
            assert facts["inode"] == private.stat().st_ino
            assert facts["device"] == private.stat().st_dev
            assert facts["uid"] == private.stat().st_uid
            assert facts["gid"] == private.stat().st_gid
            assert facts["mode"] == private.stat().st_mode
            assert facts["size"] == len(content)
        assert not published.exists()
        assert private.exists()
    assert not session.run_root.exists()


def test_generation_scaffold_sigkill_residue_recovers_only_exact_link(tmp_path):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path), "scaffold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    published = tmp_path / "ubitofu-imports.tf"
    assert published.is_file()
    process.kill()
    process.wait(timeout=5)

    with runtime_session(tmp_path) as session:
        assert not published.exists()
        assert list(session.run_root.parent.iterdir()) == [session.run_root]


@pytest.mark.parametrize("mismatch", ["bytes", "inode", "mode", "symlink", "missing"])
def test_generation_scaffold_recovery_preserves_mismatched_evidence(
    tmp_path, mismatch
):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path), "scaffold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    published = tmp_path / "ubitofu-imports.tf"
    process.kill()
    process.wait(timeout=5)
    residue = next((tmp_path / ".ubitofu" / "tmp").iterdir())
    private = residue / "generation-imports.tf"
    if mismatch == "bytes":
        published.write_bytes(b"changed evidence")
    elif mismatch == "inode":
        published.unlink()
        published.write_bytes(private.read_bytes())
        published.chmod(0o600)
    elif mismatch == "mode":
        published.chmod(0o640)
    elif mismatch == "symlink":
        published.unlink()
        published.symlink_to(private)
    else:
        private.unlink()

    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path):
            pass

    assert os.path.lexists(published)
    assert residue.exists()


def test_generation_scaffold_refuses_reserved_path_without_manifest(tmp_path):
    reserved = tmp_path / "ubitofu-imports.tf"
    reserved.write_text("operator file")

    with pytest.raises(runtime.ReservedScaffoldPathError):
        with runtime_session(tmp_path):
            pass

    assert reserved.read_text() == "operator file"


def test_generation_scaffold_refuses_path_occupied_after_session_start(tmp_path):
    reserved = tmp_path / "ubitofu-imports.tf"

    with runtime_session(tmp_path) as session:
        reserved.write_text("operator file")
        with pytest.raises(runtime.ReservedScaffoldPathError):
            with generation_import_scaffold(session, b"import {}\n"):
                pass
        assert reserved.read_text() == "operator file"
        reserved.unlink()


def test_generation_scaffold_rejects_obsolete_manifest_protocol_without_cleanup(
    tmp_path,
):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path), "scaffold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    process.kill()
    process.wait(timeout=5)
    residue = next((tmp_path / ".ubitofu" / "tmp").iterdir())
    manifest = residue / ".ubitofu-manifest"
    document = json.loads(manifest.read_text())
    document["version"] = 1
    manifest.write_text(json.dumps(document))

    with pytest.raises(UbitofuError) as exc_info:
        with runtime_session(tmp_path):
            pass

    assert not isinstance(exc_info.value, runtime.ReservedScaffoldPathError)
    assert residue.exists()
    assert (tmp_path / "ubitofu-imports.tf").exists()


def test_generation_scaffold_rejects_cross_filesystem_link_without_root_write(
    tmp_path, monkeypatch
):
    real_link = os.link

    def cross_device(source, destination, **kwargs):
        if Path(destination).name == "ubitofu-imports.tf":
            raise OSError(errno.EXDEV, "cross-device link")
        real_link(source, destination, **kwargs)

    monkeypatch.setattr(os, "link", cross_device)
    with runtime_session(tmp_path) as session:
        with pytest.raises(UbitofuError):
            with generation_import_scaffold(session, b"import {}\n"):
                pass
    assert not (tmp_path / "ubitofu-imports.tf").exists()


@pytest.mark.parametrize(
    "artifacts",
    [(), ("tf.plan",), ("generated_stub.tf",), ("tf.plan", "generated_stub.tf")],
)
def test_runtime_recovery_tolerates_each_exact_optional_artifact_state(
    tmp_path, artifacts
):
    with runtime_session(tmp_path) as session:
        for name in artifacts:
            path = session.run_root / name
            path.write_bytes(name.encode())
            path.chmod(0o600)
    assert not session.run_root.exists()


def test_scaffold_crash_before_manifest_successor_preserves_unowned_private_evidence(
    tmp_path, monkeypatch
):
    def crash_before_successor(*args, **kwargs):
        raise OSError("synthetic pre-manifest crash")

    monkeypatch.setattr(runtime, "_replace_manifest", crash_before_successor)
    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path) as session:
            with generation_import_scaffold(session, b"import {}\n"):
                pass

    assert (session.run_root / "generation-imports.tf").exists()
    assert not (tmp_path / "ubitofu-imports.tf").exists()


def test_scaffold_crash_with_valid_successor_before_replace_recovers_prepublication(
    tmp_path, monkeypatch
):
    real_replace = os.replace

    def crash_at_replace(source, destination):
        if Path(source).name == ".ubitofu-manifest.next":
            raise OSError("synthetic replace crash")
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", crash_at_replace)
    with pytest.raises(OSError, match="replace crash"):
        with runtime_session(tmp_path) as session:
            with generation_import_scaffold(session, b"import {}\n"):
                pass

    assert not session.run_root.exists()
    assert not (tmp_path / "ubitofu-imports.tf").exists()


def test_scaffold_crash_after_publish_before_workdir_fsync_recovers_exact_link(
    tmp_path, monkeypatch
):
    real_fsync = runtime._fsync_directory
    failed = False

    def crash_once(path):
        nonlocal failed
        if path == tmp_path and not failed:
            failed = True
            raise OSError("synthetic publication fsync crash")
        real_fsync(path)

    monkeypatch.setattr(runtime, "_fsync_directory", crash_once)
    with pytest.raises(OSError, match="publication fsync crash"):
        with runtime_session(tmp_path) as session:
            with generation_import_scaffold(session, b"import {}\n"):
                pass

    assert not session.run_root.exists()
    assert not (tmp_path / "ubitofu-imports.tf").exists()


def test_scaffold_crash_after_unlink_before_workdir_fsync_recovers_private_evidence(
    tmp_path, monkeypatch
):
    real_fsync = runtime._fsync_directory
    workdir_calls = 0

    def crash_second(path):
        nonlocal workdir_calls
        if path == tmp_path:
            workdir_calls += 1
            if workdir_calls == 2:
                raise OSError("synthetic cleanup fsync crash")
        real_fsync(path)

    monkeypatch.setattr(runtime, "_fsync_directory", crash_second)
    with pytest.raises(OSError, match="cleanup fsync crash"):
        with runtime_session(tmp_path) as session:
            with generation_import_scaffold(session, b"import {}\n"):
                pass

    assert not session.run_root.exists()
    assert not (tmp_path / "ubitofu-imports.tf").exists()


def test_runtime_blocks_manifest_successor_when_root_link_is_already_published(tmp_path):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path), "scaffold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    process.kill()
    process.wait(timeout=5)
    residue = next((tmp_path / ".ubitofu" / "tmp").iterdir())
    manifest = residue / ".ubitofu-manifest"
    successor = residue / ".ubitofu-manifest.next"
    successor.write_bytes(manifest.read_bytes())
    successor.chmod(0o600)

    with pytest.raises(UbitofuError):
        with runtime_session(tmp_path):
            pass

    assert successor.exists()
    assert (tmp_path / "ubitofu-imports.tf").exists()


def test_runtime_accepts_completed_scaffold_cleanup_with_no_links_left(tmp_path):
    worker = Path(__file__).parent / "helpers" / "runtime_worker.py"
    process = subprocess.Popen(
        [sys.executable, str(worker), str(tmp_path), "scaffold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "locked"
    process.kill()
    process.wait(timeout=5)
    residue = next((tmp_path / ".ubitofu" / "tmp").iterdir())
    (tmp_path / "ubitofu-imports.tf").unlink()
    (residue / "generation-imports.tf").unlink()

    with runtime_session(tmp_path) as session:
        assert list(session.run_root.parent.iterdir()) == [session.run_root]


def _control_fields(error):
    return (error.path, error.directory, error.owner_uid, error.problem, error.found)


def test_block_mode_names_a_checked_out_control_directory_and_its_mode(tmp_path):
    """Catches a .ubitofu made by a checkout failing as an unexplained internal error.

    A repository that tracks a file under .ubitofu recreates the directory on
    checkout with the default mode, 755.
    """
    private = tmp_path / ".ubitofu"
    private.mkdir()
    private.chmod(0o755)
    (private / "tracked").write_text("committed by mistake\n")
    uid = tmp_path.stat().st_uid

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path, recovery="block"):
            pytest.fail("an unsafe control directory reached command execution")

    assert _control_fields(caught.value) == (".ubitofu", True, uid, "mode", 0o755)
    assert f"found mode 755, expected a directory with mode 700 owned by uid {uid}" in str(
        caught.value
    )
    assert _mode(private) == 0o755


@pytest.mark.parametrize(
    ("arrange", "fields"),
    [
        (
            lambda private: (private / "tmp").chmod(0o750),
            (".ubitofu/tmp", True, "mode", 0o750),
        ),
        (
            lambda private: (private / "lock").chmod(0o640),
            (".ubitofu/lock", False, "mode", 0o640),
        ),
        (
            lambda private: ((private / "lock").unlink(), (private / "lock").mkdir()),
            (".ubitofu/lock", False, "type", 0),
        ),
        (
            lambda private: ((private / "lock").unlink(),
                             (private / "lock").symlink_to(private / "tmp")),
            (".ubitofu/lock", False, "symlink", 0),
        ),
        (
            lambda private: ((private / "tmp").rmdir(), (private / "tmp").write_text("")),
            (".ubitofu/tmp", True, "type", 0),
        ),
    ],
)
def test_block_mode_names_which_control_path_check_failed(tmp_path, arrange, fields):
    with runtime_session(tmp_path, recovery="block"):
        pass
    private = tmp_path / ".ubitofu"
    for child in (private / "tmp").iterdir():
        child.rmdir()
    arrange(private)

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path, recovery="block"):
            pytest.fail("an unsafe control path reached command execution")

    path, directory, problem, found = fields
    assert _control_fields(caught.value) == (
        path, directory, tmp_path.stat().st_uid, problem, found,
    )


def test_block_mode_names_a_control_directory_owned_by_someone_else(tmp_path, monkeypatch):
    """Catches a foreign owner passing, or being reported as a mode problem."""


    private = tmp_path / ".ubitofu"
    private.mkdir(mode=0o700)
    real_lstat = Path.lstat
    owner = tmp_path.stat().st_uid

    def lstat(path):
        facts = real_lstat(path)
        if path == private:
            return os.stat_result((facts.st_mode, *facts[1:4], owner + 1, *facts[5:]))
        return facts

    monkeypatch.setattr(runtime.Path, "lstat", lstat)

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path, recovery="block"):
            pytest.fail("a foreign control directory reached command execution")

    assert _control_fields(caught.value) == (".ubitofu", True, owner, "owner", owner + 1)


def test_recovery_mode_names_a_control_path_it_will_not_normalize(tmp_path):
    private = tmp_path / ".ubitofu"
    private.mkdir(mode=0o700)
    (private / "tmp").symlink_to(tmp_path)

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path):
            pass
    assert _control_fields(caught.value) == (
        ".ubitofu/tmp", True, tmp_path.stat().st_uid, "symlink", 0,
    )

    (private / "tmp").unlink()
    (private / "tmp").write_text("")
    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path):
            pass
    assert caught.value.problem == "type"


@pytest.mark.parametrize("make", [Path.mkdir, lambda path: path.symlink_to("elsewhere")])
def test_recovery_mode_names_a_lock_that_is_not_a_file(tmp_path, make):
    private = tmp_path / ".ubitofu"
    private.mkdir(mode=0o700)
    make(private / "lock")

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path):
            pass
    assert _control_fields(caught.value) == (
        ".ubitofu/lock",
        False,
        tmp_path.stat().st_uid,
        "type" if (private / "lock").is_dir() else "symlink",
        0,
    )


def test_block_mode_names_a_lock_it_cannot_open(tmp_path, monkeypatch):


    with runtime_session(tmp_path, recovery="block"):
        pass
    for child in (tmp_path / ".ubitofu" / "tmp").iterdir():
        child.rmdir()
    real_open = os.open

    def refuse(path, flags, mode=0o777):
        if Path(path).name == "lock":
            raise PermissionError(13, "denied")
        return real_open(path, flags, mode)

    monkeypatch.setattr(runtime.os, "open", refuse)

    with pytest.raises(RuntimeControlPathError) as caught:
        with runtime_session(tmp_path, recovery="block"):
            pass
    assert _control_fields(caught.value) == (
        ".ubitofu/lock", False, tmp_path.stat().st_uid, "unreadable", 0,
    )


def test_a_control_path_that_cannot_be_inspected_is_named(tmp_path):


    with pytest.raises(RuntimeControlPathError) as caught:
        runtime._validate_private(tmp_path / ".ubitofu", directory=True, owner_uid=7)
    assert _control_fields(caught.value) == (".ubitofu", True, 7, "unreadable", 0)
