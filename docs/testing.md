# Testing ubitofu

ubitofu supports CPython 3.11 through 3.14 on macOS and Linux. The CI release
matrix runs every supported Python version on Linux x86-64, Python 3.11 and 3.14
on macOS arm64, and Python 3.11 on Linux arm64. Windows is unsupported because
the worktree lock depends on `fcntl`.

OpenTofu contract and integration tests target OpenTofu 1.12.x. The JSON adapter
accepts format major version 1 and validates every field ubitofu uses.

## Local verification

Install the development dependencies into an isolated environment:

```console
python3 -m venv .venv
.venv/bin/python -m pip install -c ci/constraints.txt -e '.[dev,controller]'
```

Run the default local gate:

```console
.venv/bin/python -m ruff check .
.venv/bin/python -m mypy src
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest proofs/test_hcl_parser_proof.py -q
.venv/bin/python ci/mutation_gate.py check
git diff --check
```

The repository's pytest configuration excludes tests marked `controller` from
the default run. A focused command may name the files under active development,
for example:

```console
.venv/bin/python -m pytest tests/test_cli.py tests/test_pipeline.py \
  tests/test_integration.py tests/test_reconcile_planner.py \
  tests/test_reconcile_renderer.py -q
```

## Package verification

Build both distribution forms and test installation from the resulting
artifacts before preparing a release:

```console
.venv/bin/python -m build
.venv/bin/python -m pytest tests/test_packaging.py -q
```

The boundary CI jobs install the wheel and source distribution rather than
testing only an editable checkout.

## Controller scenarios

Controller tests live under `tests/controllertest` and require either a pinned
testcontainers image or an explicitly supplied controller. They are marked
`controller`. UniFi OS Server-only cases also carry `uos`. Emulated-device
cases carry `herder` and require a Docker socket plus the pinned herder binary.

Run all configured controller scenarios with:

```console
.venv/bin/python -m pytest -m controller tests/controllertest -q
```

To require the emulated-device cases instead of skipping them, set
`UNIFI_TEST_HERDER_BIN` to the `unifi-emu-herder` release pinned in
`tests/controllertest/pins.py`. CI and release proof runs also set
`UNIFI_TEST_REQUIRE=1`, which turns any unavailable required flavor into a
failure.

The controller contract uses flavor-specific environment variables such as
`UNIFI_TEST_<FLAVOR>_URL`, `UNIFI_TEST_<FLAVOR>_IMAGE`,
`UNIFI_TEST_EXPECT_VERSION`, and `UNIFI_TEST_REQUIRE`. See the fixtures in
`tests/controllertest` for the accepted flavor names and required credentials.
Unavailable scenarios are unrun, not counted as passing evidence.

The Network 11 scenarios run on UniFi OS Server 6, with the provider release
pinned in `tests/controllertest/pins.py`. One adopts a fresh Network 11 site.
Another adopts a Network 10.6 site, upgrades the controller in place, and
follows the id re-key with `ubitofu rekey`, checking every mapping against the
controller's own migration table. A third adopts the 10.6 site with the
previous provider release and moves to the pinned one only after the upgrade,
so rekey reads state an older release wrote. Each boots with the runtime
contract the image declares in its `org.unifi-containers.runtime` label. Run
them with:

```console
.venv/bin/python -m pytest -m uos tests/controllertest/test_scenarios_uos6.py
```

Use `UNIFI_TEST_SEEDED_URL` with real hardware only on a trusted, isolated test
network. The test harness disables TLS certificate verification and may send
administrator credentials to that URL. Production ubitofu still verifies TLS
by default.

The ordinary deterministic suite covers no-op reconciliation, UI-only capture,
independent HCL and UI changes, a same-field conflict, forbidden device
creation, endpoint absence, and health degradation using immutable snapshots or
mock transports. These tests are not live-controller evidence.

The controller suite proves classic and UniFi OS authentication, version and
readiness pins, fail-closed coverage, forbidden device creation, power
supervisor handling, and error classification. The herder cases adopt exact
emulated MACs and retain them in the provider-shaped generation snapshot. The
seeded UniFi OS and herder snapshots both confirm that unrelated coverage gaps
produce no committable candidates or worktree writes.

Apply-backed no-op and write scenarios remain parked on the provider import
defects and incomplete supported coverage tracked in
`docs/provider-import-bugs.md`. Unavailable or parked scenarios are unrun, not
passing release evidence.

## Mutation testing

Full mutation testing runs only in CI on the canonical forge. Do not start a
full local mutmut run: it is expensive and its worker artifacts are easy to
leave behind. Local work uses focused pytest commands and the non-mutating
consistency check:

```console
.venv/bin/python ci/mutation_gate.py check
```

That command verifies that the pyproject mutation scope and the per-change
module selection agree. On pull requests, the `mutation-pr` job diffs the
change against its target branch, runs the mutants for the correctness
modules it touched, and fails only when a mutant on a line the change touched
survives. Survivors elsewhere in those modules are printed for information
and belong to the weekly sweep. After a local `pr` run,
`python ci/mutation_gate.py pr-report` repeats that verdict from the existing
`mutants/` directory without mutating again.

### Full proof

The weekly schedule and manual dispatches of the `ci` workflow run one
serialized chain of jobs:

```text
forge-test -> controller -> mutation-sweep
```

The baseline and live-controller jobs must pass before the full mutation
sweep starts. Pushes to main run only the baseline jobs. Full mutmut runs
remain server-only. To prove a candidate branch, dispatch the `ci` workflow
on it from the forge's Actions tab.

Inspect the terminal mutation log rather than only the workflow headline. It
must report total, killed, survived, timeout, no-tests, suspicious, skipped,
segfault, and interrupted or not-checked results. The gate requires a mutation
score of at least 80 percent.

## Cutover contract checks

Before declaring the 0.10 command switch complete, confirm that removed runtime
paths survive only in historical changelog text or explicit removal tests:

```console
rg -n 'run_reconcile\(.*check|--check|cmd_verify|cmd_enumerate|hcl_surgeon|reporter' \
  src tests README.md pyproject.toml
```

Also exercise the CLI and receipt tests. They prove the seven-operation public
surface, common 0/1/2/3 exits, owner-only mode-0600 output, output/input collision
checks, and human/JSON projections of the same typed result.
