# ubitofu: generated
resource "unifi_device" "switch" {
  mac             = "02:00:00:00:00:01"
  mgmt_network_id = unifi_network.lan.id
  name            = "switch"

  port_override {
    index                 = 1
    native_networkconf_id = unifi_network.iot.id
  }

  lifecycle {
    ignore_changes = [x_baresip_password]
  }
}

resource "unifi_firewall_policy" "iot_to_lan" {
  action = "ALLOW"
  destination = {
    matching_target = "NETWORK",
    network_ids     = [
      unifi_network.lan.id,
      data.unifi_network.visitors.id,
      "af000000-0000-4000-8000-000000000099",
      "a2000000-0000-4000-8000-000000000004",
    ],
    zone_id = data.unifi_firewall_zone.internal.id,
  }
  name = "IoT to LAN"
  source      = {
    matching_target = "NETWORK",
    network_ids     = [
      unifi_network.iot.id,
    ],
    zone_id = unifi_firewall_zone.iot.id,
  }
}

resource "unifi_firewall_zone" "iot" {
  name = "IoT"
  network_ids = [
    unifi_network.iot.id,
  ]
}

resource "unifi_network" "iot" {
  firewall_zone_id = "a1000000-0000-4000-8000-000000000001"
  name             = "IoT"
  purpose          = "corporate"
}

resource "unifi_network" "lan" {
  firewall_zone_id = data.unifi_firewall_zone.internal.id
  name             = "LAN"
  purpose          = "corporate"
}

resource "unifi_vpn_server" "wireguard" {
  name   = "WireGuard"
  subnet = "192.0.2.1/24"

  lifecycle {
    ignore_changes = [l2tp, openvpn, wireguard]
  }
}

resource "unifi_wireguard_peer" "laptop" {
  interface_ip = "192.0.2.2"
  name         = "laptop"
  network_id   = unifi_vpn_server.wireguard.id
  public_key   = "synthetic-public-key"
}

resource "unifi_wlan" "iot" {
  ap_group_ids      = [
    data.unifi_ap_group.all_aps.id,
  ]
  name              = "IoT"
  network_id        = unifi_network.iot.id
  passphrase        = var.wlan_iot_psk
  radius_profile_id = data.unifi_radius_profile.default.id
  security          = "open"
  user_group_id     = data.unifi_client_qos_rate.default.id

  lifecycle {
    ignore_changes = [passphrase_wo, private_preshared_keys]
  }
}

data "unifi_ap_group" "all_aps" {
  name = "All APs"
  site = "default"
}

data "unifi_client_qos_rate" "default" {
  name = "Default"
  site = "default"
}

data "unifi_firewall_zone" "internal" {
  name = "Internal"
  site = "default"
}

data "unifi_network" "visitors" {
  name = "Visitors"
  site = "default"
}

data "unifi_radius_profile" "default" {
  name = "Default"
  site = "default"
}
