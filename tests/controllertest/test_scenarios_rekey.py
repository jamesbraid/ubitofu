# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Live id migration: an object re-keyed by delete and recreate.

Network 11 is not needed to re-key one object. Deleting it and creating it
again under the same name gives it a new id, and the provider loses the old
one, which is the shape rekey matches by natural key.
"""
import json

import pytest

from .seeder import Seeder

pytestmark = pytest.mark.controller

_GROUP = "unifi_firewall_group.lab"
_HCL = (
    'resource "unifi_firewall_group" "lab" {\n'
    '  name    = "lab-hosts"\n'
    '  type    = "address-group"\n'
    '  members = ["10.0.0.10", "10.0.0.11"]\n'
    "}\n"
)


@pytest.fixture
def seeder(seeded_controller):
    s = Seeder(seeded_controller)
    yield s
    s.close()


def _rekey(sbx, capsys, *args):
    capsys.readouterr()
    code = sbx.ubitofu("rekey", *args)
    return code, json.loads(capsys.readouterr().out)["outcome"]


def test_recreated_object_is_matched_rewritten_and_imported_again(
    seeded_controller, seeder, make_sandbox, capsys
):
    site = seeder.add_site("rekey-recreate")
    sbx = make_sandbox(seeded_controller, site)
    (sbx.workdir / "main.tf").write_text(_HCL)
    sbx.init()
    sbx.apply()
    [group] = [g for g in seeder.list_firewall_groups(site) if g["name"] == "lab-hosts"]
    imports = sbx.workdir / "imports.tf"
    imports.write_text(f'import {{\n  to = {_GROUP}\n  id = "{group["_id"]}"\n}}\n')
    seeder.delete_firewall_group(site, group["_id"])
    replacement = seeder.create_firewall_group(
        site, "lab-hosts", group_type=group["group_type"], members=group["group_members"]
    )
    new_id = replacement["_id"]
    assert new_id != group["_id"]
    before = {path.name: path.read_bytes() for path in sbx.workdir.glob("*.tf")}

    code, dry = _rekey(sbx, capsys)

    assert code == 0, dry
    assert {path.name: path.read_bytes() for path in sbx.workdir.glob("*.tf")} == before
    payload = dry["payload"]
    assert payload["mappings"] == [
        {"address": _GROUP, "old_id": group["_id"], "new_id": new_id, "source": "natural_key"}
    ]
    assert payload["refused"] == [
        {"address": _GROUP, "origin": "vanished", "old_id": group["_id"],
         "status": "matched", "import_id": new_id}
    ]
    assert payload["changed_paths"] == ["imports.tf"]

    code, wet = _rekey(sbx, capsys, "--write")

    assert code == 0, wet
    assert wet["payload"]["written"] is True
    assert imports.read_text() == f'import {{\n  to = {_GROUP}\n  id = "{new_id}"\n}}\n'
    assert wet["payload"]["steps"] == [
        ["tofu", "state", "rm", _GROUP],
        ["tofu", "import", _GROUP, new_id],
        ["tofu", "apply", "-refresh-only"],
        ["tofu", "plan"],
    ]
    # The operator's half, exactly as listed. Only the flags that make the
    # commands non-interactive are added.
    sbx.tofu("state", "rm", _GROUP)
    sbx.tofu("import", "-input=false", _GROUP, new_id)
    sbx.tofu("apply", "-refresh-only", "-auto-approve", "-input=false")
    sbx.tofu("plan", "-input=false", "-detailed-exitcode")

    code, again = _rekey(sbx, capsys)

    assert code == 0, again
    assert again["payload"]["mappings"] == []
    assert again["payload"]["changed_paths"] == []
    assert again["payload"]["steps"] == []
