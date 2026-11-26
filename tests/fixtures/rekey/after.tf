# A site generated before references, then upgraded to Network 11. Comments
# and layout survive the migration, including this one naming 8169ea7e441ef29b358bdefa.
import {
  to = unifi_firewall_zone.iot
  id = "0b8522ae-da64-4fb5-8181-3c328cc045c3"
}

import {
  to = unifi_firewall_zone.lan
  id = "0b8522ae-da64-4fb5-8181-3c328cc045c4" # imported by hand
}

import {
  to = unifi_network.iot
  id = "5c2f0e1a-7b3d-4e8f-9a6b-1d2c3e4f5a60"
}

import {
  to = unifi_firewall_policy.iot_to_lan
  id = "9e1d2c3b-4a5f-4e6d-8c7b-0a1b2c3d4e5f"
}

import {
  to = unifi_wlan.iot
  id = "7d6c5b4a-3e2f-4d1c-9b8a-7f6e5d4c3b2a"
}

data "unifi_firewall_zone" "internal" {
  name = "Internal"
}

resource "unifi_firewall_zone" "iot" {
  name        = "IoT"
  network_ids = [unifi_network.iot.id]
}

resource "unifi_firewall_zone" "lan" {
  name = "LAN"
}

# The zone lists this network too; the backlink is the edge that stays literal.
resource "unifi_network" "iot" {
  name             = "IoT"
  purpose          = "corporate"
  firewall_zone_id = "0b8522ae-da64-4fb5-8181-3c328cc045c3"
}

resource "unifi_firewall_policy" "iot_to_lan" {
  name   = "Block IoT to LAN"
  action = "BLOCK"

  source = {
    zone_id         = unifi_firewall_zone.iot.id
    matching_target = "ANY"
  }

  destination = {
    zone_id         = unifi_firewall_zone.lan.id
    matching_target = "ANY"
  }
}

resource "unifi_wlan" "iot" {
  name          = "IoT"
  network_id    = unifi_network.iot.id
  user_group_id = "6a9d37ad3346f05e9f31f3c0"
}

locals {
  internal_zone = "8169ea7e441ef29b358bdefc"
}
