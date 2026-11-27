# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
from __future__ import annotations

import hashlib
import json
import shutil
import stat
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from ubitofu.config import Config
from ubitofu.controller import CollectionObservation
from ubitofu.coverage import CoverageReport, Finding, render_coverage_md
from ubitofu.enumerator import EnumerationExclusion, EnumerationResult
from ubitofu.errors import TofuExecutionError, UbitofuError
from ubitofu.generate import (
    GeneratedResource,
    GenerateSnapshot,
    capture_generate_source_identities,
    collect_generate_snapshot,
    commit_generate,
    generate_input_digests,
    generate_outcome,
    parse_generated_resources,
    prepare_generate,
    render_generate,
    validate_generate_preview,
)
from ubitofu.module_index import IndexedImport, ModuleIndex, index_effective_module
from ubitofu.outcomes import (
    OutcomeItem,
    decode_receipt,
    digest_provider_schema,
    opaque_reference,
    render_json,
)
from ubitofu.reconcile_model import (
    ControllerObject,
    ControllerSnapshot,
    FileIdentity,
    ProviderSchema,
)
from ubitofu.runtime import runtime_session
from ubitofu.values import FrozenObject, freeze_value


def _empty_module() -> ModuleIndex:
    return ModuleIndex((), (), (), (), ())


def _frozen_object(value: dict[str, object]) -> FrozenObject:
    frozen = freeze_value(value)
    assert isinstance(frozen, FrozenObject)
    return frozen


def _identity(path: PurePosixPath, source: bytes) -> FileIdentity:
    return FileIdentity(
        path,
        1,
        2,
        stat.S_IFREG | 0o644,
        3,
        4,
        len(source),
        5,
        hashlib.sha256(source).hexdigest(),
    )


def test_generate_snapshot_keeps_only_immutable_reviewed_models() -> None:
    snapshot = GenerateSnapshot(
        controller=ControllerSnapshot((), (), "a" * 64),
        schema=ProviderSchema(()),
        module=_empty_module(),
        imports=(),
        variables=(),
        coverage=(),
        coverage_report=CoverageReport(),
        source_identities=(),
        resources=(),
    )

    with pytest.raises(AttributeError):
        snapshot.imports = ()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        snapshot.coverage_report.gaps = ()  # type: ignore[misc]


def test_generation_renderer_never_emits_reserved_scaffold_destination() -> None:
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        _empty_module(),
        (),
        (),
        (),
        CoverageReport(),
        (),
        (),
    )

    preview = render_generate(snapshot)

    assert PurePosixPath("ubitofu-imports.tf") not in preview.changed_paths
    assert all(
        item.relative_path != PurePosixPath("ubitofu-imports.tf")
        for item in preview.candidates
    )


def test_failed_generated_plan_removes_a_partial_nonempty_stub(tmp_path: Path) -> None:
    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            if endpoint == "v2/api/site/{site}/bgp/config":
                return [{"_id": "bgp-id", "as_number": 64512}]
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            return CollectionObservation(endpoint, (), False)

    class Runner:
        workdir = tmp_path

        def plan(
            self, *, out: Path | None = None, generate_config_out: Path | None = None
        ) -> int:
            assert generate_config_out is not None
            generate_config_out.write_bytes(b"partial generated secret")
            generate_config_out.chmod(0o600)
            raise TofuExecutionError("plan", 1, "execution failed")

    cfg = Config("https://controller.invalid", "default", workdir=str(tmp_path))

    with runtime_session(tmp_path) as session:
        with pytest.raises(TofuExecutionError):
            collect_generate_snapshot(
                cfg=cfg,
                controller=Controller(),  # type: ignore[arg-type]
                runner=Runner(),  # type: ignore[arg-type]
                module=_empty_module(),
                session=session,
            )

    assert not tuple(tmp_path.rglob("generated_stub.tf"))


def test_empty_controller_skips_generation_plan_and_builds_empty_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            return CollectionObservation(endpoint, (), False)

    class Runner:
        workdir = tmp_path

        def plan(self, **kwargs: object) -> int:
            raise AssertionError("empty generation must not run a plan")

        def providers_schema(self) -> dict[str, object]:
            return {
                "format_version": "1.0",
                "provider_schemas": {
                    "registry.opentofu.org/example/unifi": {
                        "resource_schemas": {
                            "unifi_setting": {"block": {"attributes": {}}}
                        }
                    }
                },
            }

    monkeypatch.setattr(
        "ubitofu.generate.enumerate_controller",
        lambda controller, capture_records: EnumerationResult(),
    )
    with runtime_session(tmp_path) as session:
        snapshot = collect_generate_snapshot(
            cfg=Config("https://controller.invalid", "default", workdir=str(tmp_path)),
            controller=Controller(),  # type: ignore[arg-type]
            runner=Runner(),  # type: ignore[arg-type]
            module=index_effective_module(workdir=tmp_path),
            session=session,
        )

    assert snapshot.imports == ()
    assert snapshot.resources == ()
    assert render_generate(snapshot).blocked is False


def test_accepted_enumeration_exclusion_is_visible_without_blocking_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            return CollectionObservation(endpoint, (), False)

    class Runner:
        workdir = tmp_path

        def plan(self, **kwargs: object) -> int:
            raise AssertionError("an accepted exclusion has no import to plan")

        def providers_schema(self) -> dict[str, object]:
            return {
                "format_version": "1.0",
                "provider_schemas": {
                    "registry.opentofu.org/example/unifi": {
                        "resource_schemas": {
                            "unifi_setting": {"block": {"attributes": {}}}
                        }
                    }
                },
            }

    monkeypatch.setattr(
        "ubitofu.generate.enumerate_controller",
        lambda controller, capture_records: EnumerationResult(
            accepted_exclusions=[
                EnumerationExclusion("unifi_device", "unadopted_device", 2)
            ]
        ),
    )
    with runtime_session(tmp_path) as session:
        snapshot = collect_generate_snapshot(
            cfg=Config("https://controller.invalid", "default", workdir=str(tmp_path)),
            controller=Controller(),  # type: ignore[arg-type]
            runner=Runner(),  # type: ignore[arg-type]
            module=index_effective_module(workdir=tmp_path),
            session=session,
        )

    preview = render_generate(snapshot)
    outcome = generate_outcome(preview)

    assert outcome.blocked is False
    assert [(item.reason_code, item.severity) for item in outcome.items] == [
        ("accepted_exclusion", "warning"),
        ("generation_preview", "info"),
    ]


def test_existing_unifi_ownership_blocks_before_generation_plan(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_bytes(b'resource "unifi_network" "existing" {}\n')

    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            if endpoint.endswith("/rest/networkconf"):
                return [{"_id": "network-id", "name": "existing"}]
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            return CollectionObservation(
                endpoint,
                tuple(_frozen_object(item) for item in self.collection(endpoint)),
                False,
            )

    class Runner:
        workdir = tmp_path

        def plan(self, **kwargs: object) -> int:
            raise AssertionError("ambiguous ownership must block before planning")

        def providers_schema(self) -> dict[str, object]:
            return {
                "format_version": "1.0",
                "provider_schemas": {
                    "registry.opentofu.org/example/unifi": {
                        "resource_schemas": {
                            "unifi_setting": {"block": {"attributes": {}}}
                        }
                    }
                },
            }

    with runtime_session(tmp_path) as session:
        snapshot = collect_generate_snapshot(
            cfg=Config("https://controller.invalid", "default", workdir=str(tmp_path)),
            controller=Controller(),  # type: ignore[arg-type]
            runner=Runner(),  # type: ignore[arg-type]
            module=index_effective_module(workdir=tmp_path),
            session=session,
        )

    preview = render_generate(snapshot)
    assert preview.blocked is True
    assert preview.candidates == ()


def test_collect_generate_snapshot_binds_enumerated_imports_to_exact_plan(
    tmp_path: Path,
) -> None:
    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            if endpoint == "v2/api/site/{site}/bgp/config":
                return [{"_id": "bgp-id", "as_number": 64512}]
            if endpoint == "v2/api/site/{site}/firewall/zone":
                # Built in, so never imported, but still a reference target.
                return [
                    {"_id": "a10000000000000000000002", "name": "Internal", "default_zone": True}
                ]
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            records = tuple(
                _frozen_object(item) for item in self.collection(endpoint)
            )
            return CollectionObservation(endpoint, records, False)

    schema = {
        "format_version": "1.0",
        "provider_schemas": {
            "registry.opentofu.org/example/unifi": {
                "resource_schemas": {
                    "unifi_setting": {"block": {"attributes": {}}},
                    "unifi_bgp": {
                        "block": {
                            "attributes": {
                                "as_number": {"type": "number", "optional": True}
                            }
                        }
                    },
                }
            }
        },
    }
    plan = {
        "format_version": "1.2",
        "errored": False,
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "unifi_bgp.bgp",
                        "mode": "managed",
                        "type": "unifi_bgp",
                        "name": "bgp",
                        "values": {"as_number": 64512},
                    },
                    {
                        "address": "unifi_setting.setting",
                        "mode": "managed",
                        "type": "unifi_setting",
                        "name": "setting",
                        "values": {},
                    },
                ]
            }
        },
    }

    class Runner:
        workdir = tmp_path
        plan_exit = 2

        def plan(
            self, *, out: Path | None = None, generate_config_out: Path | None = None
        ) -> int:
            assert out is not None and generate_config_out is not None
            assert (tmp_path / "ubitofu-imports.tf").is_file()
            out.write_bytes(b"saved plan")
            generate_config_out.write_bytes(b"private generated stub")
            out.chmod(0o600)
            generate_config_out.chmod(0o600)
            return self.plan_exit

        def show_json(self, plan_file: Path) -> dict[str, object]:
            assert not (tmp_path / "ubitofu-imports.tf").exists()
            assert plan_file.read_bytes() == b"saved plan"
            return plan

        def providers_schema(self) -> dict[str, object]:
            return schema

    module = index_effective_module(workdir=tmp_path)
    with runtime_session(tmp_path) as session:
        snapshot = collect_generate_snapshot(
            cfg=Config("https://controller.invalid", "default", workdir=str(tmp_path)),
            controller=Controller(),  # type: ignore[arg-type]
            runner=Runner(),  # type: ignore[arg-type]
            module=module,
            session=session,
        )

    assert tuple(item.address for item in snapshot.imports) == (
        "unifi_bgp.bgp",
        "unifi_setting.setting",
    )
    assert tuple(item.address for item in snapshot.resources) == tuple(
        item.address for item in snapshot.imports
    )
    assert snapshot.coverage_report == CoverageReport()
    assert snapshot.coverage == ()
    assert not tuple(tmp_path.rglob("generated_stub.tf"))
    assert [(item.endpoint, item.object_id, item.name) for item in snapshot.objects] == [
        ("v2/api/site/{site}/firewall/zone", "a10000000000000000000002", "Internal")
    ]


def test_collect_rejects_successful_plan_without_private_generated_output(
    tmp_path: Path,
) -> None:
    class Controller:
        site = "default"

        def collection(self, endpoint: str) -> list[dict[str, object]]:
            if endpoint == "v2/api/site/{site}/bgp/config":
                return [{"_id": "bgp-id", "as_number": 64512}]
            return []

        def collection_observation(self, endpoint: str) -> CollectionObservation:
            return CollectionObservation(
                endpoint,
                tuple(_frozen_object(item) for item in self.collection(endpoint)),
                False,
            )

    class Runner:
        workdir = tmp_path

        def plan(
            self, *, out: Path | None = None, generate_config_out: Path | None = None
        ) -> int:
            assert out is not None and generate_config_out is not None
            out.write_bytes(b"plan")
            out.chmod(0o600)
            return 2

        def show_json(self, plan_file: Path) -> dict[str, object]:
            raise AssertionError("missing generated output must block before show")

    with runtime_session(tmp_path) as session:
        with pytest.raises(UbitofuError):
            collect_generate_snapshot(
                cfg=Config("https://controller.invalid", "default", workdir=str(tmp_path)),
                controller=Controller(),  # type: ignore[arg-type]
                runner=Runner(),  # type: ignore[arg-type]
                module=index_effective_module(workdir=tmp_path),
                session=session,
            )

    assert not (tmp_path / "ubitofu-imports.tf").exists()


@pytest.mark.skipif(shutil.which("tofu") is None, reason="OpenTofu is unavailable")
def test_real_opentofu_generation_requires_the_transient_import_scaffold(
    tmp_path: Path,
) -> None:
    source = b'terraform { required_version = ">= 1.8" }\n'
    main = tmp_path / "main.tf"
    main.write_bytes(source)
    runner = __import__("ubitofu.tofu_runner", fromlist=["TofuRunner"]).TofuRunner(
        workdir=tmp_path
    )

    with runtime_session(tmp_path) as session:
        clean_exit = runner.plan(
            out=session.plan_path,
            generate_config_out=session.generated_path,
        )
        assert clean_exit == 0
        assert not session.generated_path.exists()
        session.plan_path.unlink()

        from ubitofu.runtime import generation_import_scaffold

        imports = (
            b"import {\n"
            b"  to = terraform_data.synthetic\n"
            b'  id = "synthetic-id"\n'
            b"}\n"
        )
        with generation_import_scaffold(session, imports):
            assert (tmp_path / "ubitofu-imports.tf").read_bytes() == imports
            assert runner.plan(
                out=session.plan_path,
                generate_config_out=session.generated_path,
            ) == 2
            assert session.generated_path.is_file()

        assert not (tmp_path / "ubitofu-imports.tf").exists()
        assert main.read_bytes() == source
        assert b'resource "terraform_data" "synthetic"' in session.generated_path.read_bytes()
        plan = runner.show_json(session.plan_path)
        assert parse_generated_resources(plan)[0].address == "terraform_data.synthetic"


def test_prepare_generate_indexes_and_collects_under_the_caller_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}

    def collect(**kwargs: object) -> GenerateSnapshot:
        seen.update(kwargs)
        module = kwargs["module"]
        assert isinstance(module, ModuleIndex)
        return GenerateSnapshot(
            ControllerSnapshot((), (), "a" * 64),
            ProviderSchema(()),
            module,
            (),
            module.variables,
            (),
            CoverageReport(),
            capture_generate_source_identities(workdir=tmp_path, module=module),
            (),
        )

    monkeypatch.setattr("ubitofu.generate.collect_generate_snapshot", collect)
    cfg = Config("https://controller.invalid", "default", workdir=str(tmp_path))
    runner = object()
    controller = object()

    with runtime_session(tmp_path) as session:
        preview = prepare_generate(
            cfg=cfg,
            controller=controller,  # type: ignore[arg-type]
            runner=runner,  # type: ignore[arg-type]
            session=session,
        )

    assert seen["session"] is session
    assert preview.blocked is False


def test_render_generate_replaces_secrets_with_variables_and_lifecycle(
    tmp_path: Path,
) -> None:
    module = index_effective_module(workdir=tmp_path)
    schema = _frozen_object(
        {
            "block": {
                "attributes": {
                    "name": {"type": "string", "required": True},
                    "passphrase": {
                        "type": "string",
                        "optional": True,
                        "sensitive": True,
                    },
                    "passphrase_wo": {
                        "type": "string",
                        "optional": True,
                        "write_only": True,
                    },
                }
            }
        }
    )
    plaintext = "synthetic-controller-secret"
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), ("unifi_wlan",), "a" * 64),
        ProviderSchema((("unifi_wlan", schema),)),
        module,
        (
            IndexedImport(
                "unifi_wlan.wifi", "synthetic-id", PurePosixPath("imports.tf")
            ),
        ),
        (),
        (),
        CoverageReport(),
        (),
        (
            GeneratedResource(
                "unifi_wlan.wifi",
                "unifi_wlan",
                "wifi",
                _frozen_object({"name": "wifi", "passphrase": plaintext}),
            ),
        ),
    )

    preview = render_generate(snapshot)
    candidates = b"".join(item.candidate or b"" for item in preview.candidates)

    assert preview.blocked is False
    assert plaintext.encode() not in candidates
    assert plaintext not in repr(preview.candidate_digests)
    assert b"passphrase = var.wlan_wifi_psk" in candidates
    assert b"ignore_changes = [passphrase_wo]" in candidates
    assert b'variable "wlan_wifi_psk"' in candidates

    changed_secret = type(snapshot)(
        snapshot.controller,
        snapshot.schema,
        snapshot.module,
        snapshot.imports,
        snapshot.variables,
        snapshot.coverage,
        snapshot.coverage_report,
        snapshot.source_identities,
        (
            GeneratedResource(
                "unifi_wlan.wifi",
                "unifi_wlan",
                "wifi",
                _frozen_object({"name": "wifi", "passphrase": "different-secret"}),
            ),
        ),
    )
    outcome = generate_outcome(preview)
    changed_outcome = generate_outcome(render_generate(changed_secret))
    assert dict(outcome.input_digests)["controller"] == dict(
        changed_outcome.input_digests
    )["controller"]
    assert plaintext not in repr(outcome)
    assert outcome.payload is not None


@pytest.mark.parametrize("schema_form", ["nested_type", "block_types"])
def test_render_generate_recursively_suppresses_schema_secret_fields(
    tmp_path: Path, schema_form: str
) -> None:
    if schema_form == "nested_type":
        schema_body = {
            "attributes": {
                "config": {
                    "optional": True,
                    "nested_type": {
                        "nesting_mode": "single",
                        "attributes": {
                            "label": {"type": "string", "optional": True},
                            "material": {
                                "type": "string",
                                "optional": True,
                                "sensitive": True,
                            },
                        },
                    },
                }
            }
        }
        values = {"config": {"label": "safe", "material": "innocuous-plaintext"}}
    else:
        schema_body = {
            "attributes": {},
            "block_types": {
                "auth": {
                    "nesting_mode": "list",
                    "block": {
                        "attributes": {
                            "label": {"type": "string", "optional": True},
                            "material": {
                                "type": "string",
                                "optional": True,
                                "write_only": True,
                            },
                        }
                    },
                }
            },
        }
        values = {"auth": [{"label": "safe", "material": "innocuous-plaintext"}]}
    schema = _frozen_object({"block": schema_body})
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), ("unifi_fake",), "a" * 64),
        ProviderSchema((("unifi_fake", schema),)),
        index_effective_module(workdir=tmp_path),
        (IndexedImport("unifi_fake.example", "id", PurePosixPath("imports.tf")),),
        (),
        (),
        CoverageReport(),
        (),
        (
            GeneratedResource(
                "unifi_fake.example", "unifi_fake", "example", _frozen_object(values)
            ),
        ),
    )

    preview = render_generate(snapshot)
    candidates = b"".join(item.candidate or b"" for item in preview.candidates)

    assert preview.blocked is False
    assert b"innocuous-plaintext" not in candidates
    assert b"material" not in candidates
    assert b"safe" in candidates
    assert b"ignore_changes" in candidates
    changed_values = (
        {"config": {"label": "safe", "material": "different-plaintext"}}
        if schema_form == "nested_type"
        else {"auth": [{"label": "safe", "material": "different-plaintext"}]}
    )
    changed_snapshot = GenerateSnapshot(
        snapshot.controller,
        snapshot.schema,
        snapshot.module,
        snapshot.imports,
        snapshot.variables,
        snapshot.coverage,
        snapshot.coverage_report,
        snapshot.source_identities,
        (
            GeneratedResource(
                "unifi_fake.example",
                "unifi_fake",
                "example",
                _frozen_object(changed_values),
            ),
        ),
    )
    assert dict(generate_outcome(preview).input_digests)["controller"] == dict(
        generate_outcome(render_generate(changed_snapshot)).input_digests
    )["controller"]


@pytest.mark.parametrize("source_names", [("main.tofu",), ("main.tf", "extra.tofu")])
def test_generate_uses_one_selected_active_tofu_extension(
    tmp_path: Path, source_names: tuple[str, ...]
) -> None:
    for name in source_names:
        (tmp_path / name).write_bytes(b'terraform { required_version = ">= 1.8" }\n')
    module = index_effective_module(workdir=tmp_path)
    schema = _frozen_object(
        {"block": {"attributes": {
            "name": {"type": "string", "required": True},
            "passphrase": {
                "type": "string", "optional": True, "sensitive": True
            },
        }}}
    )
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), ("unifi_wlan",), "a" * 64),
        ProviderSchema((("unifi_wlan", schema),)),
        module,
        (IndexedImport("unifi_wlan.wifi", "id", PurePosixPath("imports.tofu")),),
        module.variables,
        (),
        CoverageReport(),
        capture_generate_source_identities(workdir=tmp_path, module=module),
        (
            GeneratedResource(
                "unifi_wlan.wifi",
                "unifi_wlan",
                "wifi",
                _frozen_object({"name": "wifi", "passphrase": "secret"}),
            ),
        ),
    )

    preview = render_generate(snapshot)

    assert {
        PurePosixPath("generated.tofu"),
        PurePosixPath("imports.tofu"),
        PurePosixPath("unifi-variables.tofu"),
    } <= set(preview.changed_paths)
    assert not any(path.suffix == ".tf" for path in preview.changed_paths)


def test_unmarked_operator_coverage_blocks_without_candidates(tmp_path: Path) -> None:
    coverage_path = tmp_path / "COVERAGE.md"
    coverage_bytes = b"# Operator coverage notes\n"
    coverage_path.write_bytes(coverage_bytes)
    module = index_effective_module(workdir=tmp_path)
    identities = capture_generate_source_identities(workdir=tmp_path, module=module)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        identities,
        (),
        detached_sources=((PurePosixPath("COVERAGE.md"), coverage_bytes),),
    )

    preview = render_generate(snapshot)

    assert any(item.relative_path == PurePosixPath("COVERAGE.md") for item in identities)
    assert preview.blocked is True
    assert preview.candidates == ()
    assert coverage_path.read_bytes() == coverage_bytes


def test_owned_coverage_source_is_stale_checked_from_captured_bytes(tmp_path: Path) -> None:
    coverage_path = tmp_path / "COVERAGE.md"
    coverage_bytes = render_coverage_md(CoverageReport()).encode()
    coverage_path.write_bytes(coverage_bytes)
    module = index_effective_module(workdir=tmp_path)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        capture_generate_source_identities(workdir=tmp_path, module=module),
        (),
        detached_sources=((PurePosixPath("COVERAGE.md"), coverage_bytes),),
    )
    preview = render_generate(snapshot)
    coverage_path.write_bytes(b"# changed after preview\n")

    checked = validate_generate_preview(workdir=tmp_path, preview=preview)

    assert checked.blocked is True
    assert checked.candidates == ()


def test_render_generate_builds_one_deterministic_complete_candidate_set(
    tmp_path: Path,
) -> None:
    source = b'terraform { required_version = ">= 1.8" }\n'
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    resource_schema = _frozen_object(
        {
            "block": {
                "attributes": {
                    "name": {"type": "string", "required": True},
                    "enabled": {"type": "bool", "optional": True},
                    "id": {"type": "string", "computed": True},
                }
            }
        }
    )
    snapshot = GenerateSnapshot(
        controller=ControllerSnapshot((), ("unifi_network",), "a" * 64),
        schema=ProviderSchema((("unifi_network", resource_schema),)),
        module=module,
        imports=(
            IndexedImport(
                "unifi_network.lan", "synthetic-id", PurePosixPath("imports.tf")
            ),
        ),
        variables=(),
        coverage=(),
        coverage_report=CoverageReport(),
        source_identities=(_identity(PurePosixPath("main.tf"), source),),
        resources=(
            GeneratedResource(
                "unifi_network.lan",
                "unifi_network",
                "lan",
                _frozen_object({"name": "lan", "enabled": True, "id": "ignored"}),
            ),
        ),
    )

    preview = render_generate(snapshot)

    assert preview.blocked is False
    assert preview.changed_paths == (
        PurePosixPath("COVERAGE.md"),
        PurePosixPath("generated.tf"),
        PurePosixPath("imports.tf"),
    )
    assert tuple(item.relative_path for item in preview.candidates) == preview.changed_paths
    generated = next(
        item.candidate
        for item in preview.candidates
        if item.relative_path == PurePosixPath("generated.tf")
    )
    assert generated is not None
    assert b'# ubitofu: generated\n' in generated
    assert b'resource "unifi_network" "lan"' in generated
    assert b"id" not in generated
    assert preview.candidate_digests == tuple(
        (item.relative_path, hashlib.sha256(item.candidate or b"").hexdigest())
        for item in preview.candidates
    )


def test_render_generate_models_noops_and_owned_deletions(tmp_path: Path) -> None:
    generated = (
        b'# ubitofu: generated\nresource "unifi_network" "old" {}\n'
    )
    obsolete = b'# ubitofu: generated\nresource "unifi_wlan" "old" {}\n'
    coverage = render_coverage_md(CoverageReport()).encode()
    (tmp_path / "generated.tf").write_bytes(generated)
    (tmp_path / "generated_new.tf").write_bytes(obsolete)
    (tmp_path / "COVERAGE.md").write_bytes(coverage)
    module = index_effective_module(workdir=tmp_path)
    identities = capture_generate_source_identities(workdir=tmp_path, module=module)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        identities,
        (),
        ((PurePosixPath("COVERAGE.md"), coverage),),
    )

    preview = render_generate(snapshot)

    assert preview.blocked is False
    assert preview.changed_paths == (
        PurePosixPath("generated.tf"),
        PurePosixPath("generated_new.tf"),
    )
    by_path = {item.relative_path: item for item in preview.candidates}
    assert by_path[PurePosixPath("generated.tf")].candidate is None
    assert by_path[PurePosixPath("generated_new.tf")].candidate is None
    assert PurePosixPath("COVERAGE.md") not in by_path


def test_render_generate_reuses_the_canonical_immutable_coverage_report(
    tmp_path: Path,
) -> None:
    module = index_effective_module(workdir=tmp_path)
    report = CoverageReport(
        gaps=(Finding("field", "network.synthetic", "provider schema lacks it"),),
        accepted=(Finding("section", "system", "controller managed"),),
    )
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        report,
        (),
        (),
    )

    preview = render_generate(snapshot)

    coverage = preview.candidates[0]
    assert coverage.relative_path == PurePosixPath("COVERAGE.md")
    assert coverage.candidate == render_coverage_md(report).encode()


def test_generation_blockers_expose_no_committable_candidates(tmp_path: Path) -> None:
    for filename, source in (
        (
            "main.tf",
            b'resource "unifi_network" "lan" { name = "operator-owned" }\n',
        ),
        (
            "main.tf.json",
            b'{"resource":{"unifi_network":{"lan":{"name":"json-owned"}}}}',
        ),
        (
            "generated.tf",
            b'resource "unifi_network" "lan" { name = "unmarked" }\n',
        ),
    ):
        case = tmp_path / filename.replace(".", "-")
        case.mkdir()
        (case / filename).write_bytes(source)
        module = index_effective_module(workdir=case)
        schema = _frozen_object(
            {"block": {"attributes": {"name": {"type": "string", "required": True}}}}
        )
        snapshot = GenerateSnapshot(
            ControllerSnapshot((), ("unifi_network",), "a" * 64),
            ProviderSchema((("unifi_network", schema),)),
            module,
            (
                IndexedImport(
                    "unifi_network.lan", "synthetic-id", PurePosixPath("imports.tf")
                ),
            ),
            (),
            (),
            CoverageReport(),
            capture_generate_source_identities(workdir=case, module=module),
            (
                GeneratedResource(
                    "unifi_network.lan",
                    "unifi_network",
                    "lan",
                    _frozen_object({"name": "lan"}),
                ),
            ),
        )

        preview = render_generate(snapshot)

        assert preview.blocked is True
        assert preview.candidates == ()
        assert preview.changed_paths == ()
        assert preview.findings[0].address is not None
        assert "operator-owned" not in repr(preview.findings)

    coverage_snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        _empty_module(),
        (),
        (),
        (
            OutcomeItem(
                "generation_blocked",
                "blocking",
                None,
                "generation preview is blocked",
            ),
        ),
        CoverageReport(),
        (),
        (),
    )
    assert render_generate(coverage_snapshot).candidates == ()


def test_stale_source_blocks_before_transaction_preparation(tmp_path: Path) -> None:
    source = b'terraform { required_version = ">= 1.8" }\n'
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        capture_generate_source_identities(workdir=tmp_path, module=module),
        (),
    )
    preview = render_generate(snapshot)
    (tmp_path / "main.tf").write_bytes(b'terraform { required_version = ">= 1.9" }\n')

    checked = validate_generate_preview(workdir=tmp_path, preview=preview)

    assert checked.blocked is True
    assert checked.candidates == ()
    assert not (tmp_path / ".ubitofu" / "transactions").exists()


_ZONE = ControllerObject(
    "v2/api/site/{site}/firewall/zone",
    ("unifi_firewall_zone",),
    "a10000000000000000000003",
    "External",
    "default",
)


def _reference_snapshot(
    tmp_path: Path,
    *,
    objects: tuple[ControllerObject, ...] = (_ZONE,),
    data_sources: tuple[tuple[str, FrozenObject], ...] | None = None,
) -> GenerateSnapshot:
    (tmp_path / "main.tf").write_bytes(b'terraform { required_version = ">= 1.8" }\n')
    module = index_effective_module(workdir=tmp_path)
    block = _frozen_object({"block": {"attributes": {}}})
    return GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(
            (("unifi_network", block),),
            (("unifi_firewall_zone", block),) if data_sources is None else data_sources,
        ),
        module,
        (),
        (),
        (),
        CoverageReport(),
        capture_generate_source_identities(workdir=tmp_path, module=module),
        (),
        objects=objects,
    )


@pytest.mark.parametrize(
    "change",
    [
        {"objects": (replace(_ZONE, name="Outside"),)},
        {"objects": ()},
        {
            "data_sources": (
                (
                    "unifi_firewall_zone",
                    _frozen_object({"block": {"attributes": {"name": {"type": "string"}}}}),
                ),
            )
        },
        {"data_sources": ()},
    ],
)
def test_stale_reference_inputs_block_before_transaction_preparation(
    tmp_path: Path, change: dict[str, object]
) -> None:
    """Catches a write from candidates rendered against other ids or lookups."""
    preview = render_generate(_reference_snapshot(tmp_path))
    assert validate_generate_preview(workdir=tmp_path, preview=preview) == preview
    stale = replace(preview, snapshot=_reference_snapshot(tmp_path, **change))  # type: ignore[arg-type]

    checked = validate_generate_preview(workdir=tmp_path, preview=stale)

    assert checked.blocked is True
    assert checked.candidates == ()
    assert checked.findings[-1].address == opaque_reference("generate-blocker:stale-input")
    assert checked.snapshot is stale.snapshot
    # The blocked receipt names what the carried snapshot holds, not the pins.
    blocked = decode_receipt(render_json(generate_outcome(checked))).outcome
    assert blocked.input_digests == generate_input_digests(stale.snapshot)
    assert blocked.input_digests != preview.input_digests
    with runtime_session(tmp_path) as session:
        with pytest.raises(UbitofuError):
            commit_generate(session=session, preview=stale)
    assert not (tmp_path / "COVERAGE.md").exists()


def test_generate_receipt_pins_what_references_resolved_against(tmp_path: Path) -> None:
    """Catches a receipt that cannot tell a changed enumeration or lookup schema apart."""
    other = replace(_ZONE, object_id="a10000000000000000000002", name="Internal")
    block = _frozen_object({"block": {"attributes": {}}})

    def digests(**change: object) -> dict[str, str]:
        outcome = generate_outcome(render_generate(_reference_snapshot(tmp_path, **change)))  # type: ignore[arg-type]
        assert decode_receipt(render_json(outcome)).outcome == outcome
        return dict(outcome.input_digests)

    base = digests()
    assert set(base) == {"active_source", "controller", "controller_objects", "provider_schema"}
    # Same encoding as the reconcile receipt, so one object set has one digest.
    assert base["controller_objects"] == (
        "a7a5619c84e2c2bb1f33f099ac945225766e57ddfd70eb97828b515f70d20ebd"
    )
    assert base["provider_schema"] == digest_provider_schema(
        (("unifi_network", block),), (("unifi_firewall_zone", block),)
    )
    two = digests(objects=(_ZONE, other))
    assert digests(objects=(other, _ZONE)) == two
    assert two["controller_objects"] != base["controller_objects"]
    assert two["provider_schema"] == base["provider_schema"]
    lookup = digests(data_sources=())
    assert lookup["provider_schema"] != base["provider_schema"]
    assert lookup["controller_objects"] == base["controller_objects"]


def test_generate_receipt_without_controller_objects_is_rejected(tmp_path: Path) -> None:
    """Catches a receipt from before references pinned their inputs passing as current."""
    document = json.loads(
        render_json(generate_outcome(render_generate(_reference_snapshot(tmp_path))))
    )
    document["outcome"]["input_digests"] = [
        item for item in document["outcome"]["input_digests"] if item[0] != "controller_objects"
    ]

    with pytest.raises(UbitofuError):
        decode_receipt(json.dumps(document).encode())


def test_commit_generate_uses_one_transaction_and_rolls_back_injected_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = b'terraform { required_version = ">= 1.8" }\n'
    (tmp_path / "main.tf").write_bytes(source)
    module = index_effective_module(workdir=tmp_path)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        capture_generate_source_identities(workdir=tmp_path, module=module),
        (),
    )
    preview = render_generate(snapshot)

    import ubitofu.file_transaction as transaction

    real_apply = transaction._apply_entry
    calls = 0

    def fail_second(*args: object, **kwargs: object) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("synthetic replacement failure")
        real_apply(*args, **kwargs)  # type: ignore[arg-type]

    # Add a second owned candidate so one replacement is rolled back.
    second = preview.candidates[0]
    preview = type(preview)(
        preview.snapshot,
        preview.candidates
        + (
            type(second)(
                PurePosixPath("imports.tf"),
                None,
                b"# ubitofu: generated\n",
                hashlib.sha256(b"# ubitofu: generated\n").hexdigest(),
                second.mode,
            ),
        ),
        preview.changed_paths + (PurePosixPath("imports.tf"),),
        preview.candidate_digests
        + (
            (
                PurePosixPath("imports.tf"),
                hashlib.sha256(b"# ubitofu: generated\n").hexdigest(),
            ),
        ),
        preview.findings,
        preview.input_digests,
    )
    monkeypatch.setattr(transaction, "_apply_entry", fail_second)

    with runtime_session(tmp_path) as session:
        with pytest.raises(UbitofuError):
            commit_generate(session=session, preview=preview)

    assert not (tmp_path / "COVERAGE.md").exists()
    assert not (tmp_path / "imports.tf").exists()
    assert (tmp_path / "main.tf").read_bytes() == source


def test_commit_generate_writes_complete_preview_under_same_session(tmp_path: Path) -> None:
    module = index_effective_module(workdir=tmp_path)
    snapshot = GenerateSnapshot(
        ControllerSnapshot((), (), "a" * 64),
        ProviderSchema(()),
        module,
        (),
        (),
        (),
        CoverageReport(),
        (),
        (),
    )
    preview = render_generate(snapshot)

    with runtime_session(tmp_path) as session:
        commit_generate(session=session, preview=preview)
        assert session.run_root.exists()
        assert (tmp_path / "COVERAGE.md").read_bytes() == preview.candidates[0].candidate


def test_generated_plan_parser_copies_values_and_rejects_duplicate_addresses() -> None:
    plan: dict[str, object] = {
        "format_version": "1.2",
        "errored": False,
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "unifi_network.lan",
                        "mode": "managed",
                        "type": "unifi_network",
                        "name": "lan",
                        "values": {"name": "lan", "nested": {"enabled": True}},
                    }
                ]
            }
        },
    }

    parsed = parse_generated_resources(plan)
    values = plan["planned_values"]
    assert isinstance(values, dict)
    root = values["root_module"]
    assert isinstance(root, dict)
    rows = root["resources"]
    assert isinstance(rows, list)
    row = rows[0]
    assert isinstance(row, dict)
    row_values = row["values"]
    assert isinstance(row_values, dict)
    nested = row_values["nested"]
    assert isinstance(nested, dict)
    nested["enabled"] = False
    assert parsed == (
        GeneratedResource(
            "unifi_network.lan",
            "unifi_network",
            "lan",
            _frozen_object({"name": "lan", "nested": {"enabled": True}}),
        ),
    )

    duplicate = {
        **plan,
        "planned_values": {
            "root_module": {"resources": [row, dict(row)]},
        },
    }
    with pytest.raises(ValueError, match="duplicate generated resource"):
        parse_generated_resources(duplicate)


def test_generated_plan_parser_selects_only_exact_root_import_targets() -> None:
    expected = {
        "address": "unifi_network.lan",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "values": {"name": "lan"},
    }
    unrelated = {
        "address": "terraform_data.unrelated",
        "mode": "managed",
        "type": "terraform_data",
        "name": "unrelated",
        "values": {"input": "must not be retained"},
    }
    plan = {
        "format_version": "1.2",
        "errored": False,
        "planned_values": {
            "root_module": {
                "resources": [unrelated, expected],
                "child_modules": [
                    {
                        "address": "module.unrelated",
                        "resources": [dict(unrelated)],
                    }
                ],
            }
        },
    }

    parsed = parse_generated_resources(
        plan, expected_addresses=frozenset({"unifi_network.lan"})
    )

    assert tuple(item.address for item in parsed) == ("unifi_network.lan",)
    assert "must not be retained" not in repr(parsed)


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "data"},
        {"address": "module.child.unifi_network.lan"},
        {"address": "unifi_network.other"},
        {"values": []},
    ],
)
def test_generated_plan_parser_rejects_unsupported_resource_shapes(
    change: dict[str, object],
) -> None:
    row: dict[str, object] = {
        "address": "unifi_network.lan",
        "mode": "managed",
        "type": "unifi_network",
        "name": "lan",
        "values": {"name": "lan"},
    }
    row.update(change)
    plan = {
        "format_version": "1.2",
        "errored": False,
        "planned_values": {"root_module": {"resources": [row]}},
    }

    with pytest.raises(ValueError, match="unsupported generated resource"):
        parse_generated_resources(plan)


def test_source_identity_capture_binds_indexed_bytes_to_filesystem(tmp_path: Path) -> None:
    source = b'resource "unifi_network" "existing" {}\n'
    path = tmp_path / "main.tf"
    path.write_bytes(source)
    module = index_effective_module(workdir=tmp_path)

    identities = capture_generate_source_identities(workdir=tmp_path, module=module)

    assert identities[0].relative_path == PurePosixPath("main.tf")
    assert identities[0].sha256 == hashlib.sha256(source).hexdigest()
    path.write_bytes(b'resource "unifi_network" "changed" {}\n')
    with pytest.raises(ValueError, match="source changed during collection"):
        capture_generate_source_identities(workdir=tmp_path, module=module)
