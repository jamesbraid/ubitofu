"""The Python and OpenTofu versions the workflows install stay supported.

The forge's jobs take Python from uv and OpenTofu from ci/install-tofu.sh, so
they never run the setup-python or setup-opentofu steps. A version bump in
those steps only fails on GitHub, which gates no merge, so it is checked here.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml
from packaging.specifiers import SpecifierSet
from packaging.version import Version

REPOSITORY = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((REPOSITORY / ".github" / "workflows").glob("*.yml"))


def _steps(workflow: dict) -> list[tuple[dict, dict]]:
    """Each step with the job that runs it."""
    return [
        (job, step)
        for job in workflow.get("jobs", {}).values()
        for step in job.get("steps", [])
    ]


def _matrix_values(job: dict, key: str) -> list[str]:
    matrix = job.get("strategy", {}).get("matrix", {})
    values = list(matrix.get(key, []))
    values.extend(entry[key] for entry in matrix.get("include", []) if key in entry)
    return [str(value) for value in values]


def _setup_inputs(action: str, key: str) -> list[str]:
    """Every literal value of one input across the workflows' setup steps."""
    values = []
    for path in WORKFLOWS:
        for job, step in _steps(yaml.safe_load(path.read_text())):
            if not str(step.get("uses", "")).startswith(action + "@"):
                continue
            value = str(step.get("with", {})[key])
            matrix_key = re.fullmatch(r"\$\{\{\s*matrix\.(\w+)\s*\}\}", value)
            if matrix_key:
                found = _matrix_values(job, matrix_key.group(1))
                assert found, f"{path.name}: {value} names no matrix values"
                values.extend(found)
            else:
                values.append(value)
    return values


def _requires_python() -> SpecifierSet:
    with (REPOSITORY / "pyproject.toml").open("rb") as source:
        return SpecifierSet(tomllib.load(source)["project"]["requires-python"])


def test_workflows_install_only_supported_python_versions() -> None:
    supported = _requires_python()
    installed = _setup_inputs("actions/setup-python", "python-version")

    assert installed
    assert [v for v in installed if Version(v) not in supported] == [], supported


def test_workflows_test_both_ends_of_the_supported_python_range() -> None:
    supported = _requires_python()
    minors = [f"3.{minor}" for minor in range(30) if Version(f"3.{minor}") in supported]
    installed = set(_setup_inputs("actions/setup-python", "python-version"))

    assert {minors[0], minors[-1]} <= installed, minors


def test_workflows_install_the_opentofu_the_forge_tests() -> None:
    installer = (REPOSITORY / "ci" / "install-tofu.sh").read_text()
    [pinned] = re.findall(r'^TOFU_VERSION="([^"]+)"$', installer, re.MULTILINE)
    installed = _setup_inputs("opentofu/setup-opentofu", "tofu_version")

    assert installed
    assert {v.removeprefix("v") for v in installed} == {pinned}
