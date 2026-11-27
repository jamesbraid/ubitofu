# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Per-scenario tofu + ubitofu sandbox.

`apply()` is the deliberate test-only exception to ubitofu's never-apply
rule: scenarios need real state, and the target controller is a disposable
container. Production code paths under test never apply.
"""
import os
import re
import subprocess
from pathlib import Path

import pytest

from .pins import PROVIDER_SOURCE, PROVIDER_VERSION
from .support import RunningController

_PROVIDERS_TF = """\
terraform {{
  required_providers {{
    unifi = {{
      source  = "{provider_source}"
      version = "{provider_version}"
    }}
  }}
}}

provider "unifi" {{
  api_url        = "{api_url}"
  username       = "{username}"
  password       = "{password}"
  site           = "{site}"
  allow_insecure = true
}}
"""

_CONFIG_TOML = """\
controller_url = "{api_url}"
site = "{site}"
dialect = "classic"
username = "{username}"
password_source = "env"
password_ref = "{password_var}"
verify_tls = false
workdir = "{workdir}"
"""


class Sandbox:
    def __init__(self, workdir: Path, controller: RunningController, site: str,
                 plugin_cache: Path, monkeypatch) -> None:
        self.workdir = workdir
        suffix = re.sub(r"[^A-Za-z0-9]", "_", site).upper()
        self._env = {**os.environ, "TF_PLUGIN_CACHE_DIR": str(plugin_cache)}
        workdir.mkdir(parents=True, exist_ok=True)
        provider = {
            "provider_source": os.environ.get("UNIFI_TEST_PROVIDER_SOURCE", PROVIDER_SOURCE),
            "provider_version": os.environ.get("UNIFI_TEST_PROVIDER_VERSION", PROVIDER_VERSION),
        }
        self.config_path = workdir / "config.toml"
        if controller.api_key:
            # A UniFi OS console: ubitofu's production dialect, keyed.
            key_var = f"UNIFI_TEST_KEY_{suffix}"
            monkeypatch.setenv(key_var, controller.api_key)
            (workdir / "providers.tf").write_text(_NATIVE_PROVIDERS_TF.format(
                api_url=controller.base_url, api_key=controller.api_key, site=site,
                **provider,
            ))
            self.config_path.write_text(_NATIVE_CONFIG_TOML.format(
                api_url=controller.base_url, site=site, key_var=key_var, workdir=workdir))
            return
        password_var = f"UNIFI_TEST_PASSWORD_{suffix}"
        monkeypatch.setenv(password_var, controller.password)
        (workdir / "providers.tf").write_text(_PROVIDERS_TF.format(
            api_url=controller.base_url, username=controller.username,
            password=controller.password, site=site, **provider,
        ))
        self.config_path.write_text(_CONFIG_TOML.format(
            api_url=controller.base_url, username=controller.username,
            site=site, workdir=workdir, password_var=password_var,
        ))

    def tofu_result(self, *args: str) -> subprocess.CompletedProcess[str]:
        """Run tofu and hand back whatever it did, for a scenario that expects
        it to fail or reads -detailed-exitcode."""
        return subprocess.run(
            ["tofu", *args], cwd=str(self.workdir), env=self._env,
            capture_output=True, text=True,
        )

    def tofu(self, *args: str) -> subprocess.CompletedProcess[str]:
        proc = self.tofu_result(*args)
        if proc.returncode != 0:
            raise RuntimeError(
                f"tofu {' '.join(args)} exited {proc.returncode}:\n{proc.stderr}"
            )
        return proc

    def init(self) -> None:
        self.tofu("init", "-input=false")

    def switch_to_provider_build(self, tmp_path: Path, monkeypatch) -> None:
        """Move an initialised workdir onto the provider build, as upgrading
        the provider does. Both this sandbox's tofu and the tofu ubitofu
        starts pick it up."""
        use_provider_build(tmp_path, monkeypatch)
        self._env["TF_CLI_CONFIG_FILE"] = os.environ["TF_CLI_CONFIG_FILE"]

    def apply(self) -> None:
        self.tofu("apply", "-auto-approve", "-input=false")

    def ubitofu(self, *args: str) -> int:
        from ubitofu.cli import main
        return main(
            [*args, "--config", str(self.config_path), "--format", "json"]
        )

    def generation_preview(self):
        """Collect the exact internal preview without committing candidates.

        Live controller scenarios use this when the pinned simulator has known
        coverage gaps. The snapshot remains inspectable, while the production
        rule still suppresses every candidate and write.
        """
        from ubitofu.config import load_config
        from ubitofu.controller import controller_from_config
        from ubitofu.generate import prepare_generate
        from ubitofu.runtime import runtime_session
        from ubitofu.tofu_runner import TofuRunner

        cfg = load_config(str(self.config_path))
        with runtime_session(self.workdir) as session:
            controller = controller_from_config(cfg)
            try:
                return prepare_generate(
                    cfg=cfg,
                    controller=controller,
                    runner=TofuRunner(workdir=session.workdir),
                    session=session,
                )
            finally:
                controller.close()


#: Names a provider binary built from source, for scenarios that need a
#: provider fix the registry does not serve yet. Unset, they skip.
PROVIDER_BUILD_ENV = "UNIFI_TEST_PROVIDER_BUILD"

_DEV_OVERRIDES_TFRC = """\
provider_installation {{
  dev_overrides {{
    "{provider_source}" = "{directory}"
  }}
  direct {{}}
}}
"""


_NO_PROVIDER_BUILD = (
    f"{PROVIDER_BUILD_ENV} is unset; this scenario needs a provider built from "
    f"source until the registry serves a release past {PROVIDER_VERSION}"
)
# A plain skip, not unavailable(): no flavor is missing. The scenario waits on
# a provider release, and a required run must not fail on it. Marking the test
# skips it before its controller boots; use_provider_build checks again.
needs_provider_build = pytest.mark.skipif(
    not os.environ.get(PROVIDER_BUILD_ENV, "").strip(), reason=_NO_PROVIDER_BUILD
)


def use_provider_build(tmp_path: Path, monkeypatch) -> Path:
    """Point OpenTofu at the provider build named by PROVIDER_BUILD_ENV.

    The value is the built terraform-provider-unifi binary or the directory
    holding it. OpenTofu's dev_overrides is the only way to run an unreleased
    provider without a registry: it skips the version constraint and the
    lock file for that one provider. The CLI config goes into the environment,
    so every tofu that ubitofu starts sees it too. Returns the directory.
    """
    named = os.environ.get(PROVIDER_BUILD_ENV, "").strip()
    if not named:
        pytest.skip(_NO_PROVIDER_BUILD)
    build = Path(named).expanduser().resolve()
    directory = build.parent if build.is_file() else build
    if not (directory / "terraform-provider-unifi").is_file():
        raise FileNotFoundError(
            f"{PROVIDER_BUILD_ENV}={named!r} holds no terraform-provider-unifi binary"
        )
    tfrc = tmp_path / "dev-provider.tfrc"
    tfrc.write_text(_DEV_OVERRIDES_TFRC.format(
        provider_source=os.environ.get("UNIFI_TEST_PROVIDER_SOURCE", PROVIDER_SOURCE),
        directory=directory,
    ))
    monkeypatch.setenv("TF_CLI_CONFIG_FILE", str(tfrc))
    return directory


_NATIVE_PROVIDERS_TF = """\
terraform {{
  required_providers {{
    unifi = {{
      source  = "{provider_source}"
      version = "{provider_version}"
    }}
  }}
}}

provider "unifi" {{
  api_url        = "{api_url}"
  api_key        = "{api_key}"
  site           = "{site}"
  allow_insecure = true
}}
"""

_NATIVE_CONFIG_TOML = """\
controller_url = "{api_url}"
site = "{site}"
api_key_source = "env"
api_key_ref = "{key_var}"
verify_tls = false
workdir = "{workdir}"
"""


def native_workspace(
    workdir: Path, controller: RunningController, site: str, monkeypatch,
    *, key_var: str = "UNIFI_TEST_UOS_KEY",
) -> Path:
    """Set up a UOS native-dialect (X-API-KEY) ubitofu workspace: config.toml,
    a provider block, and `tofu init`. ubitofu generates resource/import blocks
    into the workspace but does not write the provider block, so the workspace
    supplies it. controller.api_key is the seeded UOS's baked key. Returns the
    config path.
    """
    workdir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv(key_var, controller.api_key)
    (workdir / "providers.tf").write_text(_NATIVE_PROVIDERS_TF.format(
        api_url=controller.base_url, api_key=controller.api_key, site=site,
        provider_source=os.environ.get("UNIFI_TEST_PROVIDER_SOURCE", PROVIDER_SOURCE),
        provider_version=os.environ.get("UNIFI_TEST_PROVIDER_VERSION", PROVIDER_VERSION),
    ))
    cfg = workdir / "config.toml"
    cfg.write_text(_NATIVE_CONFIG_TOML.format(
        api_url=controller.base_url, site=site, key_var=key_var, workdir=workdir))
    subprocess.run(["tofu", "init", "-input=false"], cwd=str(workdir), check=True,
                   capture_output=True)
    return cfg
