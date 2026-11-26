# A site generated before references, then upgraded to Network 11. Comments
# and layout survive the migration, including this one naming 8169ea7e441ef29b358bdefa.
import {
  to = unifi_firewall_zone.iot
  id = "8169ea7e441ef29b358bdefa"
}

import {
  to = unifi_firewall_zone.lan
  id = "8169ea7e441ef29b358bdefb" # imported by hand
}

import {
  to = unifi_network.iot
  id = "6a9d37ad3346f05e9f31f325"
}

import {
  to = unifi_firewall_policy.iot_to_lan
  id = "6a9d37ad3346f05e9f31f3a0"
}

import {
  to = unifi_wlan.iot
  id = "6a9d37ad3346f05e9f31f3b0"
}

data "unifi_firewall_zone" "internal" {
  name = "Internal"
}

resource "unifi_firewall_zone" "iot" {
  name        = "IoT"
  network_ids = ["6a9d37ad3346f05e9f31f325"]
}

resource "unifi_firewall_zone" "lan" {
  name = "LAN"
}

# The zone lists this network too; the backlink is the edge that stays literal.
resource "unifi_network" "iot" {
  name             = "IoT"
  purpose          = "corporate"
  firewall_zone_id = "8169ea7e441ef29b358bdefa"
}

resource "unifi_firewall_policy" "iot_to_lan" {
  name   = "Block IoT to LAN"
  action = "BLOCK"

  source = {
    zone_id         = "8169ea7e441ef29b358bdefa"
    matching_target = "ANY"
  }

  destination = {
    zone_id         = "8169ea7e441ef29b358bdefb"
    matching_target = "ANY"
  }
}

resource "unifi_wlan" "iot" {
  name          = "IoT"
  network_id    = "6a9d37ad3346f05e9f31f325"
  user_group_id = "6a9d37ad3346f05e9f31f3c0"
}

locals {
  internal_zone = "8169ea7e441ef29b358bdefc"
}
