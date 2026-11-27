# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Network 11 on UniFi OS Server 6: a fresh install, and a 10.6 site upgraded.

Network 11 moves the controller to PostgreSQL and re-keys every 24-hex
ObjectId to a UUID, but only when it migrates an existing 10.x database. So
the -rc-upgrade image boots on 10.6 with 11 staged beside it, and the
scenario upgrades it in place after ubitofu has adopted the site. The image
records the migrator's own old-to-new id table, which is what lets the
scenario check that rekey mapped each object to the right UUID and not just
to some UUID.

The scenarios need provider behaviour the registry does not serve yet:
importing a UUID handle, re-homing a re-keyed object, and the stale-id error.
They run against a provider build named by UNIFI_TEST_PROVIDER_BUILD and skip
without one.

Network 11 has no simulation mode, so devices could only come from the
herder, and the pinned herder release writes 15-character serials that
Network 11 cannot store. No device is seeded here until a herder release with
12-character serials is pinned.

`generate` fails closed on both sites, because the coverage gate finds
controller settings and resources the provider does not model. That is the
same gate the classic write scenarios are parked on, so the scenarios pin it
and adopt the site the way a first reconcile does.
"""
import json
import re

import pytest

from . import pins
from .sandbox import needs_provider_build, use_provider_build
from .seeder import Seeder, wireguard_key
from .support import UOS_RUN_KWARGS, unavailable

pytestmark = [pytest.mark.controller, pytest.mark.uos]

_SITE = "default"
_HEX_ID = re.compile(r'"([0-9a-fA-F]{24})"')
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# One object of every kind the provider re-homes on Network 11, plus the
# kinds a re-key leaves to rekey's natural-key match.
_SEEDED_ADDRESSES = {
    "unifi_network.lab_net",
    "unifi_firewall_zone.lab_zone",
    "unifi_firewall_policy.lab_block",
    "unifi_dns_record.lab_example_test",
    "unifi_dns_record.lab_example_test_2",
    "unifi_ap_group.lab_aps",
    "unifi_port_profile.lab_port",
    "unifi_client_qos_rate.lab_users",
}


# Provider main declares dot1x_idle_timeout with a schema default of 5m0s but
# reads a port profile that never set it as null, where dot1x_ctrl next to it
# reads its default back. So importing any such profile plans an update that
# writes 300 seconds to the controller. Pinned exactly, so the provider fix,
# or any other drift, fails here.
_KNOWN_ADOPTION_DRIFT = {
    "unifi_port_profile.lab_port": {
        "actions": ["update"], "dot1x_idle_timeout": [None, "5m0s"],
    },
}


def _seed_rekeyed_kinds(seeder: Seeder, site: str) -> None:
    """Seed one object of each kind Network 11 re-keys.

    The zone holds the network, and the policy runs from it to a built-in
    zone, so the module carries references in both directions between them.
    The DNS key carries an A and an AAAA record, which only the record type
    tells apart.
    """
    zones = {zone["name"]: zone for zone in seeder.list_zones(site)}
    if "External" not in zones:
        zones = {zone["name"]: zone for zone in seeder.migrate_to_zone_firewall(site)}
    network = seeder.create_network(site, "lab-net", vlan=210, subnet="10.99.210.1/24")
    zone = seeder.create_zone(site, "lab-zone", network_ids=[network["_id"]])
    seeder.create_firewall_policy(site, "lab-block", source_zone_id=zone["_id"],
                                  destination_zone_id=zones["External"]["_id"])
    seeder.create_dns_record(site, "lab.example.test", record_type="A", value="10.99.210.10")
    seeder.create_dns_record(site, "lab.example.test", record_type="AAAA", value="fd00::10")
    seeder.create_ap_group(site, "lab-aps")
    seeder.create_port_profile(site, "lab-port", native_network_id=network["_id"])
    seeder.create_user_group(site, "lab-users", down_kbps=10000, up_kbps=5000)


def _seed_what_names_cannot_tell_apart(seeder: Seeder, site: str) -> tuple[set[str], set[str]]:
    """Seed the shapes of a real site that rekey cannot match by name alone.

    Two policies named "allow established" run from the lab zone to two
    different built-in zones, so only their destination tells them apart.
    Two WireGuard peers on one server share the name "roamer" and differ
    by public key. Returns the policies' destination zone ids and the peers'
    addresses as reconcile names them.
    """
    zones = {zone["name"]: zone["_id"] for zone in seeder.list_zones(site)}
    # Network 10.6 names its built-in VPN zone "Vpn"; fall back on another
    # built-in zone if a later image does not.
    other = next(name for name in ("Vpn", "Hotspot", "Dmz") if name in zones)
    destinations = {zones["External"], zones[other]}
    for destination in sorted(destinations):
        seeder.create_firewall_policy(site, "allow established",
                                      source_zone_id=zones["lab-zone"],
                                      destination_zone_id=destination)
    server = seeder.create_wireguard_server(site, "lab-wg", subnet="10.99.220.1/24",
                                            port=51830)
    for host in (2, 3):
        seeder.create_wireguard_peer(site, server["_id"], "roamer",
                                     interface_ip=f"10.99.220.{host}",
                                     public_key=wireguard_key())
    return destinations, {"unifi_wireguard_peer.roamer",
                          "unifi_wireguard_peer.roamer_2"}


_ZONE_LOOKUP = re.compile(r'data "unifi_firewall_zone" "([a-z0-9_]+)" \{\n.*?\n\}\n\n?',
                          re.DOTALL)


def _inline_built_in_zones(sbx) -> set[str]:
    """Turn every zone lookup in the module into the literal id it found.

    A module written before ubitofu looked zones up by name holds a built-in
    zone only as its literal id, which no address manages and the re-key
    changes. Returns the ids inlined.
    """
    state = json.loads(sbx.tofu("show", "-json").stdout)
    found = {
        item["name"]: item["values"]["id"]
        for item in state["values"]["root_module"]["resources"]
        if item["mode"] == "data" and item["type"] == "unifi_firewall_zone"
    }
    for path in sorted(sbx.workdir.glob("*.tf")):
        text = path.read_text()
        for name in _ZONE_LOOKUP.findall(text):
            text = text.replace(f"data.unifi_firewall_zone.{name}.id", f'"{found[name]}"')
        path.write_text(_ZONE_LOOKUP.sub("", text))
    assert b"data.unifi_firewall_zone." not in b"".join(_sources(sbx).values())
    # Drop the lookups from state, so nothing but the policies holds the ids.
    sbx.apply()
    return set(found.values())


def _network_version(seeder: Seeder, site: str) -> str:
    return str(seeder._call("GET", f"/api/s/{site}/stat/sysinfo")[0]["version"])


def _ubitofu(sbx, capsys, *args: str) -> tuple[int, dict]:
    capsys.readouterr()
    code = sbx.ubitofu(*args)
    return code, json.loads(capsys.readouterr().out)["outcome"]


def _blocking(outcome: dict) -> list[tuple[str | None, str]]:
    return [(item["address"], item["reason_code"]) for item in outcome["items"]
            if item["severity"] == "blocking"]


def _sources(sbx) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in sorted(sbx.workdir.glob("*.tf"))}


def _generate_fails_closed_on_coverage(sbx, capsys) -> None:
    """Pin today's generate result on a UniFi OS site: blocked, nothing written.

    The gaps are setting fields and controller resources the provider does
    not model. When they close, generate succeeds here and this fails, which
    is the prompt to adopt through generate instead.
    """
    before = _sources(sbx)
    code, outcome = _ubitofu(sbx, capsys, "generate")
    reasons = {item["reason_code"] for item in outcome["items"]}
    assert code == 3, outcome
    assert reasons == {"coverage_gap", "accepted_exclusion", "generation_blocked"}, reasons
    assert outcome["payload"]["changed_paths"] == []
    assert _sources(sbx) == before


def _adopt(sbx, capsys) -> dict:
    """Adopt the whole site with a first reconcile, apply it, return state ids."""
    code, outcome = _ubitofu(sbx, capsys, "reconcile")
    assert code == 0, _blocking(outcome)
    appended = {item["address"] for item in outcome["items"]
                if item["reason_code"] == "live_resource_new"}
    assert _SEEDED_ADDRESSES <= appended, sorted(_SEEDED_ADDRESSES - appended)
    planned = _planned_changes(sbx)
    sbx.apply()
    assert planned == _KNOWN_ADOPTION_DRIFT, f"applying the adopted site changed: {planned}"
    _assert_no_changes(sbx)
    return _state_ids(sbx)


def _planned_changes(sbx) -> dict[str, dict]:
    """Every object the next apply would change, with the values that differ."""
    sbx.tofu("plan", "-input=false", "-out=check.tfplan")
    plan = json.loads(sbx.tofu("show", "-json", "check.tfplan").stdout)
    changed = {}
    for item in plan.get("resource_changes", []):
        change = item["change"]
        if change["actions"] == ["no-op"]:
            continue
        before, after = change.get("before") or {}, change.get("after") or {}
        changed[item["address"]] = {
            "actions": change["actions"],
            **{key: [before.get(key), after.get(key)]
               for key in sorted(set(before) | set(after))
               if before.get(key) != after.get(key)},
        }
    return changed


def _assert_no_changes(sbx) -> None:
    proc = sbx.tofu_result("plan", "-input=false", "-no-color", "-detailed-exitcode")
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]


def _state_ids(sbx) -> dict[str, str]:
    state = json.loads(sbx.tofu("show", "-json").stdout)
    resources = state.get("values", {}).get("root_module", {}).get("resources", [])
    return {item["address"]: str(item["values"]["id"]) for item in resources}


def _exec(controller, *command: str) -> tuple[int, str]:
    from testcontainers.core.docker_client import DockerClient

    container = DockerClient().client.containers.get(controller.container_id)
    code, output = container.exec_run(list(command))
    return code, output.decode(errors="replace")


def _plan_after_upgrade(sbx) -> tuple[set[str], list[dict], list[dict]]:
    """The first plan on Network 11, before anything is migrated.

    Returns the addresses the provider refused with the stale-id error, the
    planned changes and the refresh drift of a second plan made around those
    refusals, which is how the re-homed ids show.
    """
    proc = sbx.tofu_result("plan", "-input=false", "-json")
    assert proc.returncode == 1, proc.stdout[-3000:]
    messages = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
    errors = [m["diagnostic"] for m in messages
              if m.get("type") == "diagnostic" and m["diagnostic"]["severity"] == "error"]
    assert {error["summary"] for error in errors} == {"Stale Pre-Network-11 ID"}, errors
    refused = {error["address"] for error in errors}
    excluded = [f"-exclude={address}" for address in sorted(refused)]
    sbx.tofu("plan", "-input=false", "-out=around.tfplan", *excluded)
    plan = json.loads(sbx.tofu("show", "-json", "around.tfplan").stdout)
    return refused, plan.get("resource_changes", []), plan.get("resource_drift", [])


def test_uos6_images_declare_the_runtime_contract_the_harness_keeps():
    """The labelled contract on both pinned images is the hand-kept one.

    UOS 6 flavors boot from the label itself; UOS 5 images carry none, so they
    still use UOS_RUN_KWARGS. The two may differ only where the label leaves
    a setting to the image (the container= variable, baked into its Env) or
    adds one (the stop signal, which the image also declares).
    """
    from .support import _docker_available, _label_run_kwargs

    if not _docker_available():
        unavailable("docker unavailable; the image labels cannot be read")
    expected = {key: value for key, value in UOS_RUN_KWARGS.items() if key != "environment"}
    for image in (pins.UOS6_SEEDED_IMAGE, pins.UOS6_UPGRADE_IMAGE):
        declared = _label_run_kwargs(image)
        assert declared.pop("stop_signal") == "SIGRTMIN+3", image
        assert declared == expected, image


@needs_provider_build
def test_fresh_network_11_site_adopts_with_uuid_ids(
    uos6_seeded_controller, make_sandbox, tmp_path, monkeypatch, capsys
):
    ctl = uos6_seeded_controller
    use_provider_build(tmp_path, monkeypatch)
    seeder = Seeder(ctl)
    try:
        if not ctl.external:
            assert _network_version(seeder, _SITE) == pins.UOS6_NETWORK_VERSION
        _seed_rekeyed_kinds(seeder, _SITE)
    finally:
        seeder.close()
    sbx = make_sandbox(ctl, _SITE)
    sbx.init()

    _generate_fails_closed_on_coverage(sbx, capsys)
    ids = _adopt(sbx, capsys)

    # The singleton setting is keyed by site name; every object has a UUID.
    objects = {address: value for address, value in ids.items()
               if not address.startswith("unifi_setting.")}
    assert objects and all(_UUID.fullmatch(value) for value in objects.values()), objects
    hex_ids = {name: _HEX_ID.findall(source.decode()) for name, source in _sources(sbx).items()}
    assert not any(hex_ids.values()), hex_ids
    code, outcome = _ubitofu(sbx, capsys, "reconcile")
    assert code == 0, _blocking(outcome)
    assert {item["reason_code"] for item in outcome["items"]} == {"no_change"}, outcome


@needs_provider_build
def test_network_10_site_survives_the_upgrade_through_rekey(
    uos6_upgrade_controller, make_sandbox, tmp_path, monkeypatch, capsys
):
    ctl = uos6_upgrade_controller
    if not ctl.container_id:
        pytest.skip("the Network 11 upgrade runs inside the container; URL mode has none")
    use_provider_build(tmp_path, monkeypatch)
    seeder = Seeder(ctl)
    try:
        assert _network_version(seeder, _SITE) == pins.UOS6_UPGRADE_FROM_VERSION
        _seed_rekeyed_kinds(seeder, _SITE)
        built_in, peers = _seed_what_names_cannot_tell_apart(seeder, _SITE)
    finally:
        seeder.close()
    sbx = make_sandbox(ctl, _SITE)
    sbx.init()

    # On 10.6: adopt the site and prove it is in sync.
    _generate_fails_closed_on_coverage(sbx, capsys)
    before = _adopt(sbx, capsys)
    assert _SEEDED_ADDRESSES | peers <= set(before), sorted(
        _SEEDED_ADDRESSES | peers - set(before))
    twins = {address for address in before
             if address.startswith("unifi_firewall_policy.allow_established")}
    assert len(twins) == 2, sorted(before)
    assert built_in <= _inline_built_in_zones(sbx)
    _assert_no_changes(sbx)
    # The lookups are gone from state too; only managed objects are left.
    before = _state_ids(sbx)
    assert all(zone in str(_sources(sbx)) for zone in built_in)

    # The upgrade, exactly as a console runs it, then the migrator's id table.
    code, output = _exec(ctl, "python3", "-m", "unifi_runtime.upgrade")
    assert code == 0, output[-3000:]
    code, raw = _exec(ctl, "cat", "/unifi/id-mapping.json")
    assert code == 0, raw
    migrated = {row["source"]: row["target"] for row in json.loads(raw)}
    seeder = Seeder(ctl)
    try:
        assert _network_version(seeder, _SITE) == pins.UOS6_NETWORK_VERSION
    finally:
        seeder.close()

    # On 11, before any migration: the provider re-homes what it can find,
    # refuses the rest with the stale-id error, and nothing plans a create.
    refused, changes, drift = _plan_after_upgrade(sbx)
    assert {"unifi_firewall_policy.lab_block", *twins} <= refused, refused
    creates = [change["address"] for change in changes
               if "create" in change["change"]["actions"]]
    assert creates == [], creates
    rehomed = {
        item["address"]: (item["change"]["before"]["id"], item["change"]["after"]["id"])
        for item in drift
        if item["change"]["before"]["id"] != item["change"]["after"]["id"]
    }
    for address, (old, new) in rehomed.items():
        assert (old, migrated.get(old)) == (before[address], new), address
    assert _SEEDED_ADDRESSES - refused <= set(rehomed), sorted(
        _SEEDED_ADDRESSES - refused - set(rehomed))

    # rekey dry run: every changed id, each to the UUID the migrator gave it.
    sources = _sources(sbx)
    code, dry = _ubitofu(sbx, capsys, "rekey")
    assert code == 0, _blocking(dry)
    assert _sources(sbx) == sources
    payload = dry["payload"]
    mappings = {item["address"]: item for item in payload["mappings"]}
    expected = {address for address, old in before.items() if old in migrated}
    assert set(mappings) >= expected, sorted(expected - set(mappings))
    for address, item in mappings.items():
        assert migrated.get(item["old_id"]) == item["new_id"], item
        if address in before:
            assert item["old_id"] == before[address], item
    assert {item["address"] for item in payload["refused"]} == refused
    assert all(item["status"] == "matched" for item in payload["refused"]), payload["refused"]
    for item in payload["refused"]:
        new_ids = [migrated.get(part) for part in before[item["address"]].split(":")]
        assert item["import_id"].split(":")[-1] == new_ids[-1], item
    assert payload["deferred"] == []
    # Nothing manages the built-in zones: the policies that name them teach
    # their new ids, each to the UUID the migrator gave it.
    learned = payload["learned"]
    assert built_in <= {item["old_id"] for item in learned}, learned
    for item in learned:
        assert migrated.get(item["old_id"]) == item["new_id"], item
        assert item["reason"] is None, item

    code, wet = _ubitofu(sbx, capsys, "rekey", "--write")
    assert code == 0, _blocking(wet)
    assert wet["payload"]["written"] is True
    steps = wet["payload"]["steps"]
    assert steps[-2:] == [["tofu", "apply", "-refresh-only"], ["tofu", "plan"]], steps
    # The operator's half, exactly as listed, plus only the flags that make
    # each command non-interactive.
    for step in steps[:-2]:
        if step[:3] == ["tofu", "state", "rm"]:
            sbx.tofu(*step[1:])
        else:
            assert step[:2] == ["tofu", "import"], step
            sbx.tofu("import", "-input=false", *step[2:])
    sbx.tofu("apply", "-refresh-only", "-auto-approve", "-input=false")
    _assert_no_changes(sbx)

    after = _state_ids(sbx)
    for address, old in before.items():
        if old in migrated:
            assert after[address] == migrated[old], address
    # A literal id rekey kept on purpose now holds the new id, so no old id
    # may survive anywhere unless rekey reported it.
    reported = {item["value"] for item in payload["literals"]}
    left = {name: set(_HEX_ID.findall(source.decode())) - reported
            for name, source in _sources(sbx).items()}
    assert not any(left.values()), left

    code, outcome = _ubitofu(sbx, capsys, "reconcile")
    assert code == 0, _blocking(outcome)
    # The WireGuard server's private key is write-only, so for it reconcile
    # can only say it left the secret alone.
    assert {item["reason_code"] for item in outcome["items"]} == {
        "no_change", "secret_suppressed"}, outcome
    assert {item["address"] for item in outcome["items"]
            if item["reason_code"] == "secret_suppressed"} == {"unifi_vpn_server.lab_wg"}


# The adopted object whose state this scenario ages. Network 11 re-homes a
# network itself, so it is refreshed, not refused, and the plan rekey makes
# around the refusals upgrades its state the way any plan does.
_AGED = "unifi_network.lab_net"


def _age_stored_schema(sbx, address: str) -> None:
    """Store *address* under the schema version before the current one.

    The site this reproduces carried unifi_device at schema version 2 from
    0.101.2 into a provider serving version 3. The pinned registry release
    and the provider build serve the same schema versions, so nothing here
    ages state on its own, and this does it in a controlled way instead: a
    network is lowered from version 1 to 0. The provider's 0 -> 1 upgrader
    only turns integer durations into duration strings, and leaves values
    already in the current shape alone, so the aged state is one the
    provider can still upgrade. This is the test harness writing state;
    ubitofu never does.
    """
    raw = json.loads(sbx.tofu("state", "pull").stdout)
    resource_type, name = address.split(".")
    (resource,) = [
        item for item in raw["resources"]
        if (item["mode"], item["type"], item["name"]) == ("managed", resource_type, name)
    ]
    (instance,) = resource["instances"]
    assert instance["schema_version"] == 1, instance["schema_version"]
    instance["schema_version"] = 0
    raw["serial"] += 1
    aged = sbx.workdir.parent / "aged.tfstate"
    aged.write_text(json.dumps(raw))
    sbx.tofu("state", "push", str(aged))
    aged.unlink()


@needs_provider_build
def test_rekey_reads_state_an_older_provider_release_wrote(
    uos6_upgrade_controller, make_sandbox, tmp_path, monkeypatch, capsys
):
    """Adopt with the registry release, upgrade to Network 11, then rekey on the build.

    An operator moves to the provider release that supports Network 11 and
    runs rekey before anything else, so state still holds what the older
    release wrote. `tofu show -json` refuses to render that state, and only
    a plan or apply upgrades it, which the stale ids rekey exists to fix
    block. rekey reads state raw and must work anyway.
    """
    ctl = uos6_upgrade_controller
    if not ctl.container_id:
        pytest.skip("the Network 11 upgrade runs inside the container; URL mode has none")
    monkeypatch.delenv("TF_CLI_CONFIG_FILE", raising=False)
    seeder = Seeder(ctl)
    try:
        assert _network_version(seeder, _SITE) == pins.UOS6_UPGRADE_FROM_VERSION
        _seed_rekeyed_kinds(seeder, _SITE)
    finally:
        seeder.close()
    sbx = make_sandbox(ctl, _SITE)
    sbx.init()

    # On 10.6, with the registry release the providers file pins.
    selected = json.loads(sbx.tofu("version", "-json").stdout)["provider_selections"]
    assert selected == {pins.PROVIDER_SOURCE: pins.PROVIDER_VERSION}, selected
    code, outcome = _ubitofu(sbx, capsys, "reconcile")
    assert code == 0, _blocking(outcome)
    sbx.apply()
    before = _state_ids(sbx)
    assert _SEEDED_ADDRESSES <= set(before), sorted(_SEEDED_ADDRESSES - set(before))
    _age_stored_schema(sbx, _AGED)

    code, output = _exec(ctl, "python3", "-m", "unifi_runtime.upgrade")
    assert code == 0, output[-3000:]
    code, raw = _exec(ctl, "cat", "/unifi/id-mapping.json")
    assert code == 0, raw
    migrated = {row["source"]: row["target"] for row in json.loads(raw)}

    sbx.switch_to_provider_build(tmp_path, monkeypatch)
    # What rekey used to read state through, failing as it did on the site.
    shown = sbx.tofu_result("show", "-json")
    assert shown.returncode == 1, shown.stdout[-3000:]
    assert (
        f"schema version 0 for {_AGED} in state does not match version 1 from the provider"
        in shown.stderr
    ), shown.stderr[-3000:]

    sources = _sources(sbx)
    code, dry = _ubitofu(sbx, capsys, "rekey")
    assert code == 0, _blocking(dry)
    assert _sources(sbx) == sources
    mappings = {item["address"]: item for item in dry["payload"]["mappings"]}
    assert mappings[_AGED]["old_id"] == before[_AGED], mappings.get(_AGED)
    assert mappings[_AGED]["new_id"] == migrated[before[_AGED]], mappings[_AGED]
    for item in mappings.values():
        assert migrated.get(item["old_id"]) == item["new_id"], item
    expected = {address for address, old in before.items() if old in migrated}
    assert set(mappings) >= expected, sorted(expected - set(mappings))
    # A dry run only reads: the aged state is as the harness left it.
    pulled = json.loads(sbx.tofu("state", "pull").stdout)
    aged = [item for item in pulled["resources"] if item["name"] == "lab_net"]
    assert [item["instances"][0]["schema_version"] for item in aged] == [0]
