# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
import re

import pytest

from ubitofu.errors import (
    ControllerResponseError,
    ExternalDocumentError,
    ReceiptPathError,
    RuntimeControlPathError,
    TofuExecutionError,
    render_safe_error,
    tofu_diagnostics,
)


@pytest.mark.parametrize(
    "error",
    [
        TofuExecutionError("plan", 1, "provider stderr api_key=example-secret\\n\\x1b[31m"),
        ExternalDocumentError("plan", "errored", "response body password=example-secret\\t"),
        ControllerResponseError(
            "https://operator:example-secret@example.invalid/x", 401, "raw response"
        ),
        RuntimeError("x" * (100 * 1024)),
    ],
)
def test_render_safe_error_exposes_only_bounded_typed_context(error):
    rendered = render_safe_error(error)

    assert len(rendered) <= 240
    assert "example-secret" not in rendered
    assert "operator" not in rendered
    assert "password" not in rendered
    assert "\n" not in rendered and "\t" not in rendered and "\x1b" not in rendered
    assert not re.search(r"[\x00-\x1f\x7f]", rendered)


def test_typed_errors_retain_their_typed_context():
    error = TofuExecutionError("plan", 2, "execution failed")

    assert (error.command, error.exit_code, error.reason) == ("plan", 2, "execution failed")


# What OpenTofu 1.12 printed for `show -json` over state an older provider
# release wrote: no diagnostic box, one bare line.
_MARSHAL_FAILURE = (
    "Failed to marshal state to json: schema version 2 for unifi_device.basement_lab "
    "in state does not match version 3 from the provider"
)
# A boxed diagnostic as OpenTofu colours it, its body quoting a value.
_BOXED = (
    "\x1b[31m╷\x1b[0m\x1b[0m\n"
    "\x1b[31m│\x1b[0m \x1b[0m\x1b[1m\x1b[31mError: \x1b[0m\x1b[0m\x1b[1m"
    "Invalid value for unifi_wlan.LAN_X\x1b[0m\n"
    "\x1b[31m│\x1b[0m \x1b[0m\n"
    "\x1b[31m│\x1b[0m \x1b[0m\x1b[0mpassphrase = \"hunter22-body\" is too short\n"
    "\x1b[31m╵\x1b[0m\x1b[0m\n"
)


def test_tofu_diagnostics_keep_a_bare_failure_line():
    """Catches the cause of a failed show being dropped, as it was before."""
    assert tofu_diagnostics(f"{_MARSHAL_FAILURE}\n\n", {}) == (_MARSHAL_FAILURE,)
    assert tofu_diagnostics(f"Usage: tofu show\n{_MARSHAL_FAILURE}", {}) == (
        _MARSHAL_FAILURE,
    )
    assert tofu_diagnostics("", {}) == ()


def test_tofu_diagnostics_keep_only_error_summaries_never_their_bodies():
    """Catches a diagnostic body, which may quote a value, reaching the operator."""
    stderr = _BOXED + _BOXED.replace("Error: ", "Warning: ").replace("LAN_X", "warned")

    assert tofu_diagnostics(stderr + _BOXED + _MARSHAL_FAILURE, {}) == (
        "Invalid value for unifi_wlan.LAN_X",
    )


def test_tofu_diagnostics_remove_secret_environment_values():
    """Catches an API key, password or input variable value being echoed."""
    stderr = (
        "Error: login as admin with placeholder-key-long failed\n"
        "Error: variable wifi is bcde, abcdef or xyz\n"
        "Error: GET https://operator:pw@controller.invalid/api failed\n"
    )
    environ = {
        "UNIFI_API_KEY": "placeholder-key-long",
        # Inside the next value and sorting after it, so only longest-first works.
        "TF_VAR_wifi_short": "bcde",
        "TF_VAR_wifi": "abcdef",
        "TF_VAR_tiny": "xyz",
        "HOME": "admin",
    }

    assert tofu_diagnostics(stderr, environ) == (
        "login as admin with [redacted] failed",
        "variable wifi is [redacted], [redacted] or xyz",
        "GET https://[redacted]@controller.invalid/api failed",
    )


@pytest.mark.parametrize(
    "name", ["UNIFI_PASSWORD", "tf_var_x", "GH_TOKEN", "CLIENT_SECRET", "CREDENTIAL", "AUTH"]
)
def test_tofu_diagnostics_treat_credential_names_as_secret(name):
    assert tofu_diagnostics("Error: saw hidden-value", {name: "hidden-value"}) == (
        "saw [redacted]",
    )


def test_tofu_failure_renders_what_tofu_said_bounded():
    """Catches a tofu failure saying only that it failed, or saying too much."""
    many = tuple(f"error {n}" for n in range(5))

    assert render_safe_error(TofuExecutionError("show", 1, "execution failed", (
        _MARSHAL_FAILURE,
    ))) == f"tofu show failed (exit 1): execution failed; {_MARSHAL_FAILURE}"
    assert render_safe_error(TofuExecutionError("plan", 1, "execution failed", many)) == (
        "tofu plan failed (exit 1): execution failed; error 0; error 1; error 2"
    )
    assert render_safe_error(
        TofuExecutionError("plan", 1, "execution failed", ("a\x1b[31m\tb", "x" * 300))
    ) == f"tofu plan failed (exit 1): execution failed; a [31m b; {'x' * 200}"


@pytest.mark.parametrize(
    ("error", "rendered"),
    [
        (
            RuntimeControlPathError(".ubitofu", directory=True, owner_uid=501,
                                    problem="mode", found=0o755),
            "unsafe runtime control path .ubitofu: found mode 755, expected a directory "
            "with mode 700 owned by uid 501, the workdir owner; run `chmod 700 .ubitofu`. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
        (
            RuntimeControlPathError(".ubitofu/lock", directory=False, owner_uid=501,
                                    problem="owner", found=0),
            "unsafe runtime control path .ubitofu/lock: found owner uid 0, expected a "
            "file with mode 600 owned by uid 501, the workdir owner; run "
            "`chown 501 .ubitofu/lock`. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
        (
            RuntimeControlPathError(".ubitofu/lock", directory=False, owner_uid=7,
                                    problem="mode", found=0o644),
            "unsafe runtime control path .ubitofu/lock: found mode 644, expected a "
            "file with mode 600 owned by uid 7, the workdir owner; run "
            "`chmod 600 .ubitofu/lock`. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
        (
            RuntimeControlPathError(".ubitofu/tmp", directory=True, owner_uid=501,
                                    problem="symlink"),
            "unsafe runtime control path .ubitofu/tmp: found a symlink, expected a "
            "directory with mode 700 owned by uid 501, the workdir owner; move it aside "
            "and rerun. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
        (
            RuntimeControlPathError(".ubitofu", directory=True, owner_uid=501,
                                    problem="type"),
            "unsafe runtime control path .ubitofu: found something other than a "
            "directory, expected a directory with mode 700 owned by uid 501, the workdir "
            "owner; move it aside and rerun. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
        (
            RuntimeControlPathError("bad path\n", directory=True, owner_uid=501,
                                    problem="unreadable"),
            "unsafe runtime control path .ubitofu: cannot be read, expected a directory "
            "with mode 700 owned by uid 501, the workdir owner; check the permissions of "
            "its parent. "
            ".ubitofu holds private runtime state; do not track it in version control",
        ),
    ],
)
def test_unsafe_control_path_names_the_path_the_expectation_and_the_fix(error, rendered):
    """Catches an unsafe .ubitofu rendering as an unexplained internal error."""
    assert render_safe_error(error) == rendered
    assert str(error) == rendered


def test_untyped_failure_promises_no_debug_switch():
    """Catches the message pointing at a debug mode ubitofu does not have."""
    assert render_safe_error(RuntimeError("raw")) == (
        "unexpected internal error; report it with the command that failed"
    )


def _receipt(direction, receipt, path, component, problem, found=0):
    return ReceiptPathError(
        direction, receipt, path, component=component, owner_uid=501, problem=problem,
        found=found,
    )


@pytest.mark.parametrize(
    ("error", "rendered"),
    [
        (
            _receipt("output", "/tmp/r.json", "/tmp", "parent", "symlink"),
            "unsafe receipt output /tmp/r.json: parent directory /tmp is a symlink, and "
            "receipt paths never follow one; pass the path with symlinks resolved, such as "
            "`$(realpath /tmp)/r.json`",
        ),
        (
            _receipt("input", "/srv/a/b/r.json", "/srv/a", "parent", "symlink"),
            "unsafe receipt input /srv/a/b/r.json: parent directory /srv/a is a symlink, "
            "and receipt paths never follow one; pass the path with symlinks resolved, "
            "such as `$(realpath /srv/a/b)/r.json`",
        ),
        (
            _receipt("output", "/srv/f/r.json", "/srv/f", "parent", "type"),
            "unsafe receipt output /srv/f/r.json: parent /srv/f is not a directory; pass "
            "a path inside a directory",
        ),
        (
            _receipt("output", "/srv/d/r.json", "/srv/d", "parent", "unreadable"),
            "unsafe receipt output /srv/d/r.json: parent directory /srv/d is missing or "
            "cannot be read; create it or check its permissions",
        ),
        (
            _receipt("output", "/srv/d/r.json", "/srv/d", "parent", "changed"),
            "unsafe receipt output /srv/d/r.json: parent directory /srv/d changed while "
            "ubitofu was writing the receipt; rerun once nothing else is changing it",
        ),
        (
            _receipt("input", "/srv/d/r.json", "/srv/d", "parent", "changed"),
            "unsafe receipt input /srv/d/r.json: parent directory /srv/d changed while "
            "ubitofu was reading the receipt; rerun once nothing else is changing it",
        ),
        (
            _receipt("output", "/srv/r.json", "/srv/r.json", "receipt", "symlink"),
            "unsafe receipt output /srv/r.json: it is a symlink; remove the symlink or "
            "pass the path it points to",
        ),
        (
            _receipt("output", "/srv/r.json", "/srv/r.json", "receipt", "type"),
            "unsafe receipt output /srv/r.json: it is not a regular file; pass the path "
            "of a regular file",
        ),
        (
            _receipt("input", "/srv/r.json", "/srv/r.json", "receipt", "unreadable"),
            "unsafe receipt input /srv/r.json: it is missing or cannot be read; check the "
            "path and its permissions",
        ),
        (
            _receipt("output", "/srv/r.json", "/srv/r.json", "receipt", "owner", 0),
            "unsafe receipt output /srv/r.json: it is owned by uid 0, not uid 501, the "
            "workdir owner; run `chown 501 /srv/r.json`",
        ),
        (
            _receipt("input", "/srv/r.json", "/srv/r.json", "receipt", "mode", 0o644),
            "unsafe receipt input /srv/r.json: it has mode 644, not 600; run "
            "`chmod 600 /srv/r.json`",
        ),
        (
            _receipt("input", "/srv/r.json", "/srv/r.json", "receipt", "size", 0),
            "unsafe receipt input /srv/r.json: it is empty; pass a receipt ubitofu wrote",
        ),
        (
            _receipt("input", "/srv/r.json", "/srv/r.json", "receipt", "size", 131073),
            "unsafe receipt input /srv/r.json: it is 131073 bytes, larger than any "
            "receipt; pass a receipt ubitofu wrote",
        ),
        (
            _receipt("output", "/srv/r.json", "/srv/r.json", "receipt", "changed"),
            "unsafe receipt output /srv/r.json: it changed while ubitofu was writing it; "
            "rerun once nothing else is changing it",
        ),
        (
            _receipt("input", "/srv/r.json", "/srv/r.json", "receipt", "changed"),
            "unsafe receipt input /srv/r.json: it changed while ubitofu was reading it; "
            "rerun once nothing else is changing it",
        ),
        (
            _receipt("output", "/srv/r.json", "/srv/module", "workdir", "type"),
            "unsafe receipt output /srv/r.json: workdir /srv/module is not a directory; "
            "run ubitofu from the module directory",
        ),
        (
            _receipt("output", "/my dir/r.json\n", "/my dir", "parent", "symlink"),
            "unsafe receipt output (path not shown): parent directory (path not shown) is "
            "a symlink, and receipt paths never follow one; pass the path with symlinks "
            "resolved, such as `$(realpath DIR)/FILE`",
        ),
        (
            _receipt("output", "/my dir/r.json", "/my dir", "parent", "symlink"),
            "unsafe receipt output (path not shown): parent directory (path not shown) is "
            "a symlink, and receipt paths never follow one; pass the path with symlinks "
            "resolved, such as `$(realpath DIR)/r.json`",
        ),
    ],
)
def test_unsafe_receipt_path_names_the_component_the_problem_and_the_fix(error, rendered):
    """Catches a refused --output or baseline path rendering as an internal error."""
    assert render_safe_error(error) == rendered
    assert str(error) == rendered
