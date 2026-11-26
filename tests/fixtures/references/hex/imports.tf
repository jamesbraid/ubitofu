# ubitofu: generated
import {
  to = unifi_device.switch
  id = "02:00:00:00:00:01"
}

import {
  to = unifi_firewall_policy.iot_to_lan
  id = "a40000000000000000000001"
}

import {
  to = unifi_firewall_zone.iot
  id = "a10000000000000000000001"
}

import {
  to = unifi_network.iot
  id = "a20000000000000000000002"
}

import {
  to = unifi_network.lan
  id = "a20000000000000000000001"
}

import {
  to = unifi_vpn_server.wireguard
  id = "a20000000000000000000006"
}

import {
  to = unifi_wireguard_peer.laptop
  id = "a20000000000000000000006:a30000000000000000000001"
}

import {
  to = unifi_wlan.iot
  id = "a50000000000000000000001"
}
