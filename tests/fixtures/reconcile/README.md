# Reconcile test fixtures

Sanitized fixtures shaped like real `tofu show -json` plan output and UniFi
controller device lists. Every identifying value is a placeholder.

## Scrubbing rules applied

- Device MACs are deterministic placeholders: `58:d6:1f:00:00:0a` (MAC A) and
  `58:d6:1f:00:00:0b` (MAC B). Both share the base name `U7 Pro Wall` to produce
  the slug-collision shape the naming tests exercise.
- Object IDs are 24-hex placeholders (e.g. `aabbccddeeff001122334455`).
- Passphrase, PSK, and key values are the literal `REDACTED`.
- Host names, domains, and public IPs are replaced with `example.test` and
  `10.0.0.0/8` placeholders.

## Fixture inventory

| File | Shape exercised |
|------|----------------|
| `committed.tf` | Single managed device (MAC A) — no WLAN block |
| `plan_two_same_name.json` | Two `unifi_device` entries sharing base name `u7_pro_wall`; MAC A is no-op, MAC B is create |
| `plan_orphan.json` | Managed device (no-op) + `unifi_port_forward.example_fwd` with `delete` action absent from `committed.tf` |
| `plan_new_secret.json` | Managed device (no-op) + new `unifi_wlan.example_net` create with `passphrase = "REDACTED"` |
| `controller_devices.json` | Two-element device list with same `name` and distinct MACs |

## Shapes

The device-collision shape follows `unifi_device` blocks keyed by MAC. The orphan
shape uses a `unifi_port_forward` present in state but absent from committed
config. The WLAN secret shape follows a `unifi_wlan` whose `passphrase` is a
write-only sensitive field.

## Refreshed plans (`refresh/`)

Real `tofu show -json` output from OpenTofu 1.12.0 and the pinned provider
against the pinned seeded controller. Each plan follows one
`unifi_firewall_group.lab` that a previous run applied as `lab-hosts`, after
the controller API changed it the way the UI would. `<shape>.records.json` is
the controller's `rest/firewallgroup` collection taken right after the plan.

OpenTofu refreshes before it plans, so `prior_state` already holds the
controller's current values. The previous run survives only as each
`resource_drift` entry's `before`, and a refresh that leaves no objects drops
`prior_state` from the document altogether.

| Shape | What changed on the controller |
|-------|-------------------------------|
| `insync` | Nothing |
| `ui_edit` | Renamed to `lab-servers` |
| `conflict` | Renamed to `lab-servers` while the HCL renames it to `lab-clients` |
| `deleted` | Deleted |
| `rekeyed` | Deleted and recreated with the same name, so it has a new id |
| `rehomed_noop` | Not captured here: a `unifi_firewall_zone` in the shape a provider build that re-homes ids on Read produced, a no-op change whose drift entry carries the old id |
| `empty` | Nothing applied yet: a module with no resources and no state, planned against provider 0.114.0. OpenTofu writes neither `prior_state` nor `resource_changes`. It has no records file |

Scrubbed: the provider block's URL and password, the site name, the site id
in the records, and the timestamp. `schema.json` keeps only the two resource
schemas these plans use.
