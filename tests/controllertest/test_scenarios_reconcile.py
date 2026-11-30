# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Live reconcile scenarios (S1..)."""
import json
import re

import pytest

from .scenario import adopt
from .seeder import Seeder

pytestmark = pytest.mark.controller


@pytest.fixture
def seeder(seeded_controller):
    s = Seeder(seeded_controller)
    yield s
    s.close()


@pytest.mark.skip(
    reason="parked until two things land: the provider import fix (merged on "
    "provider main as 94c36a88, unreleased; see docs/provider-import-bugs.md) "
    "and a coverage gate that accepts the unifi_setting fields a fresh site "
    "carries but the provider does not model. Verified end to end against a "
    "local build of that provider commit with the setting gaps silenced."
)
def test_s1_in_sync_reconcile_exits_zero(seeded_controller, seeder, make_sandbox, capsys):
    site = seeder.add_site("s1-in-sync")
    seeder.create_network(site, "s1-net", vlan=210, subnet="10.99.210.1/24")
    sbx = adopt(seeded_controller, site, make_sandbox)
    capsys.readouterr()  # drop adoption output
    code = sbx.ubitofu("reconcile")
    out = capsys.readouterr().out
    assert code == 0, out
    outcome = json.loads(out)["outcome"]
    assert outcome["blocked"] is False
    assert {item["reason_code"] for item in outcome["items"]} <= {"no_change"}


_GROUP = "unifi_firewall_group.lab"


def _group_hcl(name: str) -> str:
    return (
        'resource "unifi_firewall_group" "lab" {\n'
        f'  name    = "{name}"\n'
        '  type    = "address-group"\n'
        '  members = ["10.0.0.10", "10.0.0.11"]\n'
        "}\n"
    )


def _applied_group(seeder, sbx, site):
    """Apply one firewall group straight from HCL and return its record.

    Written by hand rather than generated: what is under test is how the next
    refreshed plan reads a controller-side change, and a generated site drags
    in every resource the fresh site carries.
    """
    (sbx.workdir / "main.tf").write_text(_group_hcl("lab-hosts"))
    sbx.init()
    sbx.apply()
    [group] = [g for g in seeder.list_firewall_groups(site) if g["name"] == "lab-hosts"]
    return group


def _reconcile_items(sbx, capsys, address):
    capsys.readouterr()
    code = sbx.ubitofu("reconcile")
    outcome = json.loads(capsys.readouterr().out)["outcome"]
    return code, outcome, [i for i in outcome["items"] if i["address"] == address]


def _planned_changes(sbx):
    """Every resource the next apply would create, update or delete.

    Imports of objects reconcile appended are expected and are not changes in
    themselves; an import that would also rewrite the object is.
    """
    sbx.tofu("plan", "-input=false", "-out=check.tfplan")
    plan = json.loads(sbx.tofu("show", "-json", "check.tfplan").stdout)
    return {rc["address"]: rc["change"]["actions"] for rc in plan["resource_changes"]
            if rc["change"]["actions"] != ["no-op"]}


def test_ui_edit_is_captured_into_hcl_not_reverted(seeded_controller, seeder,
                                                   make_sandbox, capsys):
    site = seeder.add_site("ui-edit-capture")
    sbx = make_sandbox(seeded_controller, site)
    group = _applied_group(seeder, sbx, site)
    seeder.update_firewall_group(site, group, {"name": "lab-servers"})

    code, outcome, items = _reconcile_items(sbx, capsys, _GROUP)

    # Reading the refreshed state as the merge base made this a pending code
    # change, which the next apply would have reverted.
    assert [i["reason_code"] for i in items] == ["live_only_change"], outcome
    blocking = [(i["address"], i["reason_code"]) for i in outcome["items"]
                if i["severity"] == "blocking"]
    assert outcome["blocked"] is False, blocking
    assert code == 0, blocking
    assert (sbx.workdir / "main.tf").read_text() == _group_hcl("lab-servers")
    # Reconcile also appended the rest of the fresh site. Applying the result
    # must change nothing: not the captured group, and not the objects it
    # imports.
    assert _planned_changes(sbx) == {}


def test_first_reconcile_of_an_empty_module_adopts_the_site(seeded_controller, seeder,
                                                            make_sandbox, capsys):
    # A module with no resources plans no resource_changes at all, which is
    # still a first run: everything the controller holds is new.
    site = seeder.add_site("empty-first-run")
    sbx = make_sandbox(seeded_controller, site)
    sbx.init()

    capsys.readouterr()
    code = sbx.ubitofu("reconcile")
    outcome = json.loads(capsys.readouterr().out)["outcome"]

    blocking = [(i["address"], i["reason_code"]) for i in outcome["items"]
                if i["severity"] == "blocking"]
    assert code == 0, blocking
    appended = {i["address"] for i in outcome["items"]
                if i["reason_code"] == "live_resource_new"}
    assert "unifi_network.default" in appended, outcome
    assert 'resource "unifi_network" "default"' in (
        sbx.workdir / "reconciled_new.tf").read_text()
    assert _planned_changes(sbx) == {}


def test_ui_created_object_is_appended_with_references_not_ids(seeded_controller, seeder,
                                                               make_sandbox, capsys):
    site = seeder.add_site("append-references")
    sbx = make_sandbox(seeded_controller, site)
    _applied_group(seeder, sbx, site)
    [lan] = seeder.list_networks(site)
    profile = seeder.create_port_profile(site, "lab-port", native_network_id=lan["_id"])

    code, outcome, _ = _reconcile_items(sbx, capsys, _GROUP)

    blocking = [(i["address"], i["reason_code"]) for i in outcome["items"]
                if i["severity"] == "blocking"]
    assert code == 0, blocking
    appended = (sbx.workdir / "reconciled_new.tf").read_text()
    [port] = [chunk for chunk in appended.split("\nresource ")
              if chunk.startswith('"unifi_port_profile"')]
    # Reconcile appends the profile and the network it carries in the same
    # run, so the profile names the network by reference. The ids appear
    # only in the import blocks. The block holds every attribute the provider
    # reads, so `=` is aligned past the name.
    assert re.search(r"\n  native_networkconf_id += unifi_network\.default\.id\n", port), (
        appended
    )
    assert appended.count(lan["_id"]) == 1, appended
    assert appended.count(profile["_id"]) == 1, appended
    assert (sbx.workdir / "main.tf").read_text() == _group_hcl("lab-hosts")
    # The module validates, so the reference resolves and forms no cycle.
    sbx.tofu("validate", "-no-color")


def test_recreated_object_reports_id_change_and_edits_nothing(seeded_controller, seeder,
                                                              make_sandbox, capsys):
    site = seeder.add_site("id-change")
    sbx = make_sandbox(seeded_controller, site)
    group = _applied_group(seeder, sbx, site)
    # Same name, new id: what a firmware re-key looks like from outside.
    seeder.delete_firewall_group(site, group["_id"])
    replacement = seeder.create_firewall_group(
        site, "lab-hosts", group_type=group["group_type"],
        members=group["group_members"],
    )
    assert replacement["_id"] != group["_id"]
    before = {path.name: path.read_bytes() for path in sbx.workdir.glob("*.tf")}

    code, outcome, items = _reconcile_items(sbx, capsys, _GROUP)

    assert [i["reason_code"] for i in items] == ["controller_id_changed"], outcome
    new_half = [i for i in outcome["items"] if i["reason_code"] == "controller_id_changed"
                and i["address"] != _GROUP]
    assert [i["address"] for i in new_half] == ["unifi_firewall_group.lab_hosts"], outcome
    assert outcome["blocked"] is True
    assert code != 0
    assert {path.name: path.read_bytes() for path in sbx.workdir.glob("*.tf")} == before


_ADDED = "unifi_firewall_group.added"
_ADDED_HCL = (
    'resource "unifi_firewall_group" "added" {\n'
    '  name    = "lab-added"\n'
    '  type    = "address-group"\n'
    '  members = ["10.0.0.20"]\n'
    "}\n"
)


def test_object_added_in_code_is_a_pending_create(seeded_controller, seeder,
                                                  make_sandbox, capsys):
    site = seeder.add_site("code-create")
    sbx = make_sandbox(seeded_controller, site)
    _applied_group(seeder, sbx, site)
    # The controller assigns the id on create, so until the apply this group
    # has none for reconcile to look up.
    main = sbx.workdir / "main.tf"
    main.write_text(main.read_text() + _ADDED_HCL)

    code, outcome, items = _reconcile_items(sbx, capsys, _ADDED)

    assert [i["reason_code"] for i in items] == ["pending_create"], outcome
    blocking = [(i["address"], i["reason_code"]) for i in outcome["items"]
                if i["severity"] == "blocking"]
    assert outcome["blocked"] is False, blocking
    assert code == 0, blocking
    assert main.read_text() == _group_hcl("lab-hosts") + _ADDED_HCL
    assert _planned_changes(sbx) == {_ADDED: ["create"]}
