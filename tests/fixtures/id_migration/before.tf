# Zones and policies — hand maintained. Comments and layout MUST survive the
# id migration, including this one naming a10000000000000000000001.
import {
  to = unifi_firewall_zone.iot
  id = "a10000000000000000000001"
}

import {
  to = unifi_firewall_zone.lan
  id = "a10000000000000000000002" # imported by hand
}

import {
  to = unifi_network.iot
  id = "a20000000000000000000001"
}

import {
  to = unifi_wireguard_peer.laptop
  id = "a20000000000000000000002:a30000000000000000000001"
}

import {
  to = unifi_user_group.limited
  id = "default:a50000000000000000000001"
}

resource "unifi_firewall_zone" "iot" {
  name = "IoT"
  network_ids = [
    "a20000000000000000000001",
    unifi_network.guest.id, # already a reference
  ]
}

resource "unifi_firewall_zone" "lan" {
  name        = "LAN"
  network_ids = ["a20000000000000000000003"] # stale: not in the map
}

resource "unifi_firewall_policy" "iot_to_lan" {
  name   = "Block IoT to LAN"
  action = "BLOCK"

  source = {
    zone_id     = "a10000000000000000000001"
    ip_group_id = "a70000000000000000000001"
  }

  destination = {
    zone_id     = "a10000000000000000000002"
    network_ids = ["a20000000000000000000001", "a20000000000000000000003"]
  }

  description = "was a10000000000000000000001" # partial match, never rewritten
}

resource "unifi_network" "iot" {
  name          = "IoT"
  purpose       = "corporate"
  vlan_id       = 30
  user_group_id = "a50000000000000000000001"
}

resource "unifi_network" "guest" {
  name    = "Guest"
  purpose = "guest"
  vlan_id = 40
}

resource "unifi_port_profile" "trunk" {
  name                  = "Trunk"
  native_networkconf_id = "a20000000000000000000001"
}

resource "unifi_wlan" "iot" {
  name              = "IoT"
  network_id        = "a20000000000000000000001"
  user_group_id     = "a50000000000000000000001"
  radius_profile_id = "a60000000000000000000001"
}

resource "unifi_device" "core_switch" {
  mac             = "58:d6:1f:00:00:0a"
  mgmt_network_id = "a20000000000000000000001"

  port_override {
    number                = 1
    native_networkconf_id = "a20000000000000000000001"
  }
}

data "unifi_network" "default" {
  id = "a20000000000000000000002"
}

locals {
  iot_zone = "a10000000000000000000001"
}

resource "unifi_firewall_policy" "computed" {
  name = "Computed"
  source = {
    zone_id = coalesce(var.zone_override, "a10000000000000000000001")
  }
  destination = {
    zone_id = "${var.zone_prefix}a10000000000000000000002"
  }
  description = <<-EOT
    a10000000000000000000001
  EOT
}
