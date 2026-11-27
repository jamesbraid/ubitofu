# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import importlib
import subprocess
from pathlib import Path

import pytest

from ubitofu.errors import ExternalDocumentError, TofuExecutionError
from ubitofu.tofu_json import PlanDiagnostic
from ubitofu.tofu_runner import TofuRunner


def test_runner_does_not_export_the_removed_tofu_error_alias():
    module = importlib.import_module("ubitofu.tofu_runner")

    assert not hasattr(module, "TofuError")


def _fake_run(record):
    def run(args, **kwargs):
        record.append(args)
        return subprocess.CompletedProcess(
            args, 0, stdout='{"format_version":"1.0","errored":false}', stderr=""
        )

    return run


def test_mutating_subcommands_refused(tmp_path):
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run([]))
    with pytest.raises(TofuExecutionError, match="apply"):
        r._run(["apply", "-auto-approve"])
    with pytest.raises(TofuExecutionError, match="destroy"):
        r._run(["destroy", "-auto-approve"])
    with pytest.raises(TofuExecutionError, match="tofu state failed"):
        r._run(["state", "rm", "unifi_network.lan"])
    with pytest.raises(TofuExecutionError, match="refresh"):
        r._run(["refresh"])  # refresh WRITES state -> forbidden


def test_readonly_subcommands_permitted(tmp_path):
    # Incremental mode needs read-only state inspection: these must NOT raise.
    calls = []
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run(calls))
    r._run(["show", "-json"])  # current-state read
    r._run(["state", "list"])  # read-only state subcommand
    assert ["tofu", "show", "-json"] in calls
    assert ["tofu", "state", "list"] in calls


def test_plan_uses_detailed_exitcode_and_generate_config(tmp_path):
    calls = []
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run(calls))
    r.plan(out=tmp_path / "tf.plan", generate_config_out=tmp_path / "gen.tf")
    args = calls[0]
    assert args[0] == "tofu"
    assert "plan" in args
    assert "-detailed-exitcode" in args
    assert any(a.startswith("-generate-config-out=") for a in args)
    assert "apply" not in args


@pytest.mark.parametrize("generate", [False, True])
def test_plan_excludes_each_named_address(tmp_path, generate):
    calls = []
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run(calls))
    r.plan(
        out=tmp_path / "tf.plan",
        generate_config_out=tmp_path / "gen.tf" if generate else None,
        exclude=("unifi_device.ap", "unifi_network.lan"),
    )
    excluded = [arg for arg in calls[0] if arg.startswith("-exclude")]
    assert excluded == ["-exclude=unifi_device.ap", "-exclude=unifi_network.lan"]

    r.plan()
    assert not any(arg.startswith("-exclude") for arg in calls[1])


@pytest.mark.parametrize("generate", [False, True])
def test_plan_always_refreshes(tmp_path, generate):
    # An inherited TF_CLI_ARGS_plan=-refresh=false lands before these flags;
    # the explicit one after it wins.
    calls = []
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run(calls))
    r.plan(
        out=tmp_path / "tf.plan",
        generate_config_out=tmp_path / "gen.tf" if generate else None,
    )
    assert calls[0].count("-refresh=true") == 1
    assert not any(arg.startswith("-refresh=f") for arg in calls[0])


def test_runner_enforces_private_umask_for_opentofu_outputs(tmp_path):
    calls = []

    def run(args, **kwargs):
        calls.append(kwargs)
        out = next((arg.removeprefix("-out=") for arg in args if arg.startswith("-out=")), None)
        generated = next(
            (
                arg.removeprefix("-generate-config-out=")
                for arg in args
                if arg.startswith("-generate-config-out=")
            ),
            None,
        )
        assert out is not None and generated is not None
        Path(out).write_bytes(b"plan")
        Path(generated).write_bytes(b"generated")
        Path(out).chmod(0o644)
        Path(generated).chmod(0o644)
        return subprocess.CompletedProcess(args, 2, stdout="", stderr="")

    plan = tmp_path / "tf.plan"
    generated = tmp_path / "generated.tf"
    runner = TofuRunner(workdir=tmp_path, _runner=run)

    assert runner.plan(out=plan, generate_config_out=generated) == 2

    assert calls[0]["umask"] == 0o077
    assert plan.stat().st_mode & 0o777 == 0o600
    assert generated.stat().st_mode & 0o777 == 0o600


def test_plan_requires_generated_output_path_to_be_absent(tmp_path):
    generated = tmp_path / "generated.tf"
    generated.write_bytes(b"must survive")
    calls = []
    runner = TofuRunner(workdir=tmp_path, _runner=_fake_run(calls))

    with pytest.raises(TofuExecutionError):
        runner.plan(out=tmp_path / "tf.plan", generate_config_out=generated)

    assert generated.read_bytes() == b"must survive"
    assert calls == []


def test_ordinary_plan_secures_output_and_refuses_preexisting_path(tmp_path):
    calls = []

    def run(args, **kwargs):
        calls.append(kwargs)
        out = next(arg.removeprefix("-out=") for arg in args if arg.startswith("-out="))
        Path(out).write_bytes(b"plan")
        Path(out).chmod(0o644)
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    plan = tmp_path / "tf.plan"
    runner = TofuRunner(workdir=tmp_path, _runner=run)

    assert runner.plan(out=plan) == 0
    assert plan.stat().st_mode & 0o777 == 0o600
    assert calls[0]["umask"] == 0o077

    plan.write_bytes(b"must survive")
    with pytest.raises(TofuExecutionError):
        runner.plan(out=plan)
    assert plan.read_bytes() == b"must survive"
    assert len(calls) == 1


def test_failed_generated_plan_secures_partial_plan_for_runtime_cleanup(tmp_path):
    def run(args, **kwargs):
        out = next(arg.removeprefix("-out=") for arg in args if arg.startswith("-out="))
        generated = next(
            arg.removeprefix("-generate-config-out=")
            for arg in args
            if arg.startswith("-generate-config-out=")
        )
        Path(out).write_bytes(b"partial plan")
        Path(generated).write_bytes(b"partial generated")
        Path(out).chmod(0o644)
        Path(generated).chmod(0o644)
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="failed")

    plan = tmp_path / "tf.plan"
    generated = tmp_path / "generated.tf"
    runner = TofuRunner(workdir=tmp_path, _runner=run)

    with pytest.raises(TofuExecutionError):
        runner.plan(out=plan, generate_config_out=generated)

    assert plan.stat().st_mode & 0o777 == 0o600
    assert not generated.exists()


def test_plan_generate_config_rejects_nonzero_and_removes_partial_stub(tmp_path):
    # A non-zero plan is never usable, even if OpenTofu left a partial stub.
    stub = tmp_path / "gen.tf"

    def run(args, **kwargs):
        stub.write_text('resource "unifi_x" "y" {\n  bad = "all"\n}\n')
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="Invalid Attribute Value")

    r = TofuRunner(workdir=tmp_path, _runner=run)
    with pytest.raises(TofuExecutionError):
        r.plan(out=tmp_path / "tf.plan", generate_config_out=stub)
    assert not stub.exists()


def test_plan_generate_config_raises_when_stub_not_written(tmp_path):
    # A genuine failure (auth error, etc.) writes no stub -> must still raise.
    stub = tmp_path / "gen.tf"

    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="auth boom")

    r = TofuRunner(workdir=tmp_path, _runner=run)
    with pytest.raises(TofuExecutionError, match="tofu plan failed"):
        r.plan(out=tmp_path / "tf.plan", generate_config_out=stub)


def test_plan_generate_config_raises_when_stub_empty(tmp_path):
    stub = tmp_path / "gen.tf"

    def run(args, **kwargs):
        stub.write_text("")  # written but empty -> not usable
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="empty boom")

    r = TofuRunner(workdir=tmp_path, _runner=run)
    with pytest.raises(TofuExecutionError, match="tofu plan failed"):
        r.plan(out=tmp_path / "tf.plan", generate_config_out=stub)


def test_show_json_parses(tmp_path):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(
            args, 0,
            stdout=(
                '{"format_version":"1.0","errored":false,'
                '"planned_values": {"root_module": {"resources": []}}}'
            ),
            stderr="",
        )

    r = TofuRunner(workdir=tmp_path, _runner=run)
    supplied = tmp_path / "tf.plan"
    out = r.show_json(supplied)
    assert out["planned_values"]["root_module"]["resources"] == []
    assert calls == [["tofu", "show", "-json", str(supplied)]]


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        ('{"version":4,"resources":[]}\n', {"version": 4, "resources": []}),
        ("", None),
        (" \n", None),
    ],
)
def test_pull_state_reads_raw_state_without_rendering_it(tmp_path, stdout, expected):
    """Catches state being read through show -json, or an absent state failing."""
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    assert TofuRunner(workdir=tmp_path, _runner=run).pull_state() == expected
    assert calls == [["tofu", "state", "pull"]]


def test_pull_state_rejects_malformed_json(tmp_path):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout="{", stderr="")

    with pytest.raises(ExternalDocumentError) as caught:
        TofuRunner(workdir=tmp_path, _runner=run).pull_state()
    assert (caught.value.kind, caught.value.field, caught.value.reason) == (
        "state",
        "json",
        "malformed JSON",
    )


def test_is_clean_maps_exit_codes(tmp_path):
    r = TofuRunner(workdir=tmp_path, _runner=_fake_run([]))
    assert r.is_clean(0) is True
    assert r.is_clean(2) is False


def test_run_raises_on_error_exit(tmp_path):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="boom")

    r = TofuRunner(workdir=tmp_path, _runner=run)
    with pytest.raises(TofuExecutionError, match="tofu providers failed"):
        r.providers_schema()


@pytest.mark.parametrize(
    ("method", "args", "returncode"),
    [
        ("plan", (), 1),
        ("plan", (), 3),
        ("show_json", ("tf.plan",), 2),
        ("pull_state", (), 2),
        ("providers_schema", (), 2),
    ],
)
def test_only_detailed_plan_accepts_exit_two(tmp_path, method, args, returncode):
    def run(command, **kwargs):
        return subprocess.CompletedProcess(
            command, returncode, stdout="{}", stderr="provider stderr"
        )

    runner = TofuRunner(workdir=tmp_path, _runner=run)
    call = getattr(runner, method)
    with pytest.raises(TofuExecutionError):
        if method == "plan":
            call(out=tmp_path / "tf.plan")
        else:
            call(*(tmp_path / arg if arg == "tf.plan" else arg for arg in args))


@pytest.mark.parametrize(
    "stdout",
    [
        "not-json",
        '{"format_version":"2.0","errored":false}',
        '{"format_version":"1.0"}',
        '{"format_version":"1.0","errored":true}',
    ],
)
def test_show_json_rejects_invalid_plan_documents(tmp_path, stdout):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    with pytest.raises(ExternalDocumentError):
        TofuRunner(workdir=tmp_path, _runner=run).show_json(tmp_path / "tf.plan")


_REFUSED_STREAM = (
    Path(__file__).parent / "fixtures" / "rekey" / "refused.plan.jsonl"
).read_text()


def test_plan_diagnostics_reads_the_machine_stream_of_a_failed_plan(tmp_path):
    """Catches a refused plan reading as an operational failure, or flags going missing."""
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 1, stdout=_REFUSED_STREAM, stderr="")

    plan = tmp_path / "tf.plan"
    runner = TofuRunner(workdir=tmp_path, _runner=run)

    code, diagnostics = runner.plan_diagnostics(
        out=plan, exclude=("unifi_wlan.iot", "unifi_firewall_policy.iot_to_lan")
    )

    assert code == 1
    assert diagnostics == (
        PlanDiagnostic("Stale Pre-Network-11 ID", "unifi_firewall_policy.iot_to_lan"),
    )
    assert calls[0][0] == [
        "tofu",
        "plan",
        "-input=false",
        "-detailed-exitcode",
        "-refresh=true",
        "-json",
        f"-out={plan}",
        "-exclude=unifi_wlan.iot",
        "-exclude=unifi_firewall_policy.iot_to_lan",
    ]
    assert calls[0][1]["umask"] == 0o077


@pytest.mark.parametrize("returncode", [0, 2])
def test_plan_diagnostics_secures_the_plan_it_wrote(tmp_path, returncode):
    def run(args, **kwargs):
        out = next(arg.removeprefix("-out=") for arg in args if arg.startswith("-out="))
        Path(out).write_bytes(b"plan")
        Path(out).chmod(0o644)
        return subprocess.CompletedProcess(args, returncode, stdout="", stderr="")

    plan = tmp_path / "tf.plan"

    assert TofuRunner(workdir=tmp_path, _runner=run).plan_diagnostics(out=plan) == (
        returncode,
        (),
    )
    assert plan.stat().st_mode & 0o777 == 0o600


def test_plan_diagnostics_secures_partial_output_when_tofu_itself_fails(tmp_path):
    def run(args, **kwargs):
        out = next(arg.removeprefix("-out=") for arg in args if arg.startswith("-out="))
        Path(out).write_bytes(b"partial")
        Path(out).chmod(0o644)
        return subprocess.CompletedProcess(args, 3, stdout="", stderr="crashed")

    plan = tmp_path / "tf.plan"

    with pytest.raises(TofuExecutionError) as caught:
        TofuRunner(workdir=tmp_path, _runner=run).plan_diagnostics(out=plan)
    assert (caught.value.command, caught.value.exit_code) == ("plan", 3)
    assert plan.stat().st_mode & 0o777 == 0o600


def test_plan_diagnostics_refuses_a_preexisting_plan_path(tmp_path):
    calls = []
    plan = tmp_path / "tf.plan"
    plan.write_bytes(b"must survive")

    with pytest.raises(TofuExecutionError) as caught:
        TofuRunner(workdir=tmp_path, _runner=_fake_run(calls)).plan_diagnostics(out=plan)

    assert (caught.value.command, caught.value.exit_code) == ("plan", 2)
    assert caught.value.reason == "output path already exists"
    assert plan.read_bytes() == b"must survive"
    assert calls == []


def test_failed_tofu_says_why_without_secret_values(tmp_path, monkeypatch):
    """Catches tofu's own explanation being dropped, or carrying a secret along."""
    stderr = (
        "Failed to marshal state to json: schema version 2 for unifi_device.basement_lab "
        "in state does not match version 3 from the provider k3y-value-1"
    )
    monkeypatch.setenv("UNIFI_API_KEY", "k3y-value-1")

    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="", stderr=stderr)

    with pytest.raises(TofuExecutionError) as caught:
        TofuRunner(workdir=tmp_path, _runner=run).pull_state()
    assert caught.value.detail == (stderr.replace("k3y-value-1", "[redacted]"),)
    assert str(caught.value) == (
        "tofu state failed (exit 1): execution failed; Failed to marshal state to json: "
        "schema version 2 for unifi_device.basement_lab in state does not match version 3 "
        "from the provider [redacted]"
    )


def test_a_failure_without_stderr_has_no_detail(tmp_path):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="")

    with pytest.raises(TofuExecutionError) as caught:
        TofuRunner(workdir=tmp_path, _runner=run).pull_state()
    assert caught.value.detail == ()
