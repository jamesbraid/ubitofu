# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Thin, independent seeding client — deliberately NOT the code under test.

Contract: a failed seed fails the scenario; it must never decay into an
empty-collection skip (a fresh controller has empty collections for nearly
everything — a gate that skips on empty is vacuously green).
"""
import base64
import os
import time
from typing import Any

import httpx

from .readiness import login_client
from .support import RunningController


class SeedError(Exception):
    pass


def wireguard_key() -> str:
    """A random WireGuard key: 32 bytes, base64. The controller checks only the shape."""
    return base64.b64encode(os.urandom(32)).decode()


class Seeder:
    def __init__(self, ctl: RunningController) -> None:
        if ctl.api_key:
            # UniFi OS: the Network API sits under /proxy/network on 443 and
            # takes the baked key, so every path below works unchanged.
            self._client: httpx.Client = httpx.Client(
                base_url=f"{ctl.base_url}/proxy/network", verify=False, timeout=30.0,
                headers={"X-API-KEY": ctl.api_key},
            )
        else:
            self._client = login_client(ctl.base_url, ctl.username, ctl.password)

    def close(self) -> None:
        self._client.close()

    def _call(self, method: str, path: str, body: dict | None = None) -> list[dict]:
        resp = self._client.request(method, path, json=body)
        try:
            payload: dict[str, Any] = resp.json()
        except ValueError as exc:
            raise SeedError(f"{method} {path}: non-JSON HTTP {resp.status_code}") from exc
        if resp.status_code >= 400 or payload.get("meta", {}).get("rc") != "ok":
            raise SeedError(f"{method} {path}: HTTP {resp.status_code}: {payload.get('meta')}")
        return list(payload.get("data", []))

    # --- sites -----------------------------------------------------------
    def add_site(self, desc: str) -> str:
        data = self._call("POST", "/api/s/default/cmd/sitemgr",
                          {"cmd": "add-site", "desc": desc})
        if not data or "name" not in data[0]:
            raise SeedError(f"add-site returned no site payload: {data!r}")
        return str(data[0]["name"])

    # --- networks ---------------------------------------------------------
    def create_network(self, site: str, name: str, *, vlan: int, subnet: str,
                       **extra: object) -> dict:
        body: dict[str, object] = {
            "name": name, "purpose": "corporate",
            "vlan_enabled": True, "vlan": vlan,
            "ip_subnet": subnet, "dhcpd_enabled": False,
        }
        body.update(extra)
        data = self._call("POST", f"/api/s/{site}/rest/networkconf", body)
        if not data:
            raise SeedError("create_network: empty data")
        return data[0]

    def update_network(self, site: str, network_id: str, patch: dict) -> dict:
        data = self._call("PUT", f"/api/s/{site}/rest/networkconf/{network_id}", patch)
        if not data:
            raise SeedError("update_network: empty data")
        return data[0]

    def delete_network(self, site: str, network_id: str) -> None:
        self._call("DELETE", f"/api/s/{site}/rest/networkconf/{network_id}")

    def list_networks(self, site: str) -> list[dict]:
        return self._call("GET", f"/api/s/{site}/rest/networkconf")

    # --- firewall groups ----------------------------------------------------
    def list_firewall_groups(self, site: str) -> list[dict]:
        return self._call("GET", f"/api/s/{site}/rest/firewallgroup")

    def create_firewall_group(self, site: str, name: str, *, group_type: str,
                              members: list[str]) -> dict:
        data = self._call("POST", f"/api/s/{site}/rest/firewallgroup", {
            "name": name, "group_type": group_type, "group_members": members,
        })
        if not data:
            raise SeedError("create_firewall_group: empty data")
        return data[0]

    def update_firewall_group(self, site: str, group: dict, patch: dict) -> dict:
        # The classic PUT replaces the whole object, as the UI's save does.
        data = self._call("PUT", f"/api/s/{site}/rest/firewallgroup/{group['_id']}",
                          {**group, **patch})
        if not data:
            raise SeedError("update_firewall_group: empty data")
        return data[0]

    def delete_firewall_group(self, site: str, group_id: str) -> None:
        self._call("DELETE", f"/api/s/{site}/rest/firewallgroup/{group_id}")

    # --- port profiles ------------------------------------------------------
    def create_port_profile(self, site: str, name: str, *, native_network_id: str) -> dict:
        data = self._call("POST", f"/api/s/{site}/rest/portconf", {
            "name": name, "forward": "all","native_networkconf_id": native_network_id,
        })
        if not data:
            raise SeedError("create_port_profile: empty data")
        return data[0]

    def _v2(self, method: str, path: str, body: object = None) -> Any:
        """Call a v2 endpoint, which answers with a bare value, no envelope."""
        resp = self._client.request(method, path, json=body)
        if resp.status_code >= 400:
            raise SeedError(f"{method} {path}: HTTP {resp.status_code}: {resp.text[:300]}")
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise SeedError(
                f"{method} {path}: non-JSON HTTP {resp.status_code}: {resp.text[:200]}"
            ) from exc

    # --- zone-based firewall (v2) -------------------------------------------
    def migrate_to_zone_firewall(self, site: str) -> list[dict]:
        """Switch the site to the zone-based firewall and return its zones.

        A site with no gateway starts on the legacy firewall, where zones and
        policies cannot be written: a zone POST answers 404
        api.err.CouldNotFindHotspotFirewallZone, yet leaves a half-made zone
        behind. The migration seeds the built-in zones synchronously, so an
        empty list afterwards means it did not take.
        """
        self._v2("POST", f"/v2/api/site/{site}/firewall/migrate", None)
        zones = self.list_zones(site)
        if not zones:
            raise SeedError("zone firewall migration answered 2xx but seeded no zones")
        return zones

    def list_zones(self, site: str) -> list[dict]:
        return list(self._v2("GET", f"/v2/api/site/{site}/firewall/zone"))

    def create_zone(self, site: str, name: str, *, network_ids: list[str]) -> dict:
        return dict(self._v2("POST", f"/v2/api/site/{site}/firewall/zone",
                             {"name": name, "network_ids": network_ids}))

    def create_firewall_policy(self, site: str, name: str, *, source_zone_id: str,
                               destination_zone_id: str) -> dict:
        """A block-everything policy from one zone to another."""
        def endpoint(zone_id: str) -> dict:
            return {"zone_id": zone_id, "matching_target": "ANY",
                    "port_matching_type": "ANY", "match_opposite_ports": False}

        return dict(self._v2("POST", f"/v2/api/site/{site}/firewall-policies", {
            "name": name, "action": "BLOCK", "enabled": True, "ip_version": "BOTH",
            "protocol": "all", "logging": False, "create_allow_respond": False,
            "connection_state_type": "ALL", "connection_states": [],
            "match_ip_sec": False, "match_opposite_protocol": False,
            "icmp_typename": "ANY", "icmp_v6_typename": "ANY",
            "schedule": {"mode": "ALWAYS"},
            "source": endpoint(source_zone_id),
            "destination": endpoint(destination_zone_id),
        }))

    # --- DNS records, AP groups (v2) -----------------------------------------
    def create_dns_record(self, site: str, key: str, *, record_type: str,
                          value: str) -> dict:
        return dict(self._v2("POST", f"/v2/api/site/{site}/static-dns", {
            "key": key, "record_type": record_type, "value": value, "enabled": True,
        }))

    def create_ap_group(self, site: str, name: str) -> dict:
        return dict(self._v2("POST", f"/v2/api/site/{site}/apgroups",
                             {"name": name, "device_macs": []}))

    # --- WireGuard -----------------------------------------------------------
    def create_wireguard_server(self, site: str, name: str, *, subnet: str,
                                port: int) -> dict:
        data = self._call("POST", f"/api/s/{site}/rest/networkconf", {
            "name": name, "purpose": "remote-user-vpn", "enabled": True,
            "vpn_type": "wireguard-server", "ip_subnet": subnet, "local_port": port,
            "x_wireguard_private_key": wireguard_key(),
            # The UI binds a new server to the first WAN on every address; left
            # unset, adoption plans the provider's default of the same.
            "wireguard_interface": "wan", "wireguard_local_wan_ip": "any",
        })
        if not data:
            raise SeedError("create_wireguard_server: empty data")
        return data[0]

    def create_wireguard_peer(self, site: str, network_id: str, name: str, *,
                              interface_ip: str, public_key: str) -> dict:
        """Add one peer; the controller only takes peers as a batch."""
        created = self._v2("POST", f"/v2/api/site/{site}/wireguard/{network_id}/users/batch", [{
            "name": name, "interface_ip": interface_ip, "public_key": public_key,
            "allowed_ips": [f"{interface_ip}/32"],
        }])
        if not isinstance(created, list) or len(created) != 1:
            raise SeedError(f"create_wireguard_peer: expected one peer, got {created!r}")
        return dict(created[0])

    # --- user groups --------------------------------------------------------
    def create_user_group(self, site: str, name: str, *, down_kbps: int,
                          up_kbps: int) -> dict:
        data = self._call("POST", f"/api/s/{site}/rest/usergroup", {
            "name": name, "qos_rate_max_down": down_kbps, "qos_rate_max_up": up_kbps,
        })
        if not data:
            raise SeedError("create_user_group: empty data")
        return data[0]

    # --- power supervisors (v2) --------------------------------------------
    def create_power_supervisor(self, site: str, client_mac: str) -> dict:
        """POST a power supervisor and return the created record.

        v2 endpoints answer with a bare object, not the classic
        ``{"meta": {...}, "data": [...]}`` envelope, so this cannot go through
        ``_call``. ``power_sources`` is deliberately empty: the controller
        resolves the upstream PoE port itself and fills it on read.
        """
        path = f"/v2/api/site/{site}/power-supervisors"
        body = {"client_mac": client_mac, "enabled": True, "power_sources": [],
                "settings": {"heartbeat_interval": 60, "silence_threshold": 900,
                             "power_off_duration": 120}}
        resp = self._client.post(path, json=body)
        try:
            payload = resp.json()
        except ValueError as exc:
            raise SeedError(
                f"POST {path}: non-JSON HTTP {resp.status_code}: {resp.text[:200]}"
            ) from exc
        if resp.status_code >= 400:
            raise SeedError(f"POST {path}: HTTP {resp.status_code}: {payload}")
        if not isinstance(payload, dict):
            raise SeedError(f"POST {path}: expected an object, got {payload!r}")
        return payload

    # Readiness is not this class's job: the images hold their own boot back
    # until the v2 surface and the demo fleet are up, so scenarios have
    # nothing left to gate on. See tests/controllertest/readiness.py.

    # --- devices ----------------------------------------------------------
    def list_devices(self, site: str) -> list[dict]:
        return self._call("GET", f"/api/s/{site}/stat/device")

    def adopt_device(self, site: str, mac: str) -> None:
        """Adopt a pending device so it becomes a real site-DB row.

        A power supervisor can only reference an adopted device: the
        controller 404s ``api.err.PowerConsumerDeviceNotFound`` otherwise.
        """
        self._call("POST", f"/api/s/{site}/cmd/devmgr", {"cmd": "adopt", "mac": mac})

    def delete_device(self, site: str, mac: str) -> None:
        """Delete (forget) a device.

        Sim/demo-mode devices start pending-adoption (``adopted: false``,
        no ``_id`` — not a real site-DB row): ``cmd/sitemgr delete-device``
        only knows about adopted devices and 400s ``api.err.UnknownDevice``
        for anything else. Adopt first, mirroring the real-world "UI-adopted
        device later removed" case this seeds for. Immediately after adopt
        the device holds a transient busy lock (observed ~9-10s against the
        10.4.57-sim image) during which delete-device 400s
        ``api.err.DeviceBusy``; retry through that specific error rather
        than sleep-and-guess. Any other error is a real failure.
        """
        self._call("POST", f"/api/s/{site}/cmd/devmgr", {"cmd": "adopt", "mac": mac})
        deadline = time.monotonic() + 45.0
        while True:
            resp = self._client.post(f"/api/s/{site}/cmd/sitemgr",
                                      json={"cmd": "delete-device", "mac": mac})
            try:
                payload: dict[str, Any] = resp.json()
            except ValueError as exc:
                raise SeedError(
                    f"delete-device: non-JSON HTTP {resp.status_code}") from exc
            meta = payload.get("meta", {})
            if meta.get("rc") == "ok":
                return
            if meta.get("msg") != "api.err.DeviceBusy" or time.monotonic() >= deadline:
                raise SeedError(f"delete-device: HTTP {resp.status_code}: {meta}")
            time.sleep(1.0)
