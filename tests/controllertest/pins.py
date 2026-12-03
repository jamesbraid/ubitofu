# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 James Braid
"""Single source of truth for controller test-target pins.

Contract: one version pin per flavor lineage; every image reference and
version expectation derives from these constants (env-overridable at the
fixture layer, never here).

Image references carry a digest as well as a tag, because the tag alone does
not identify a build. unifi-containers rebuilds a published version in place
when the image changes without an upstream change — 10.4.57-sim has been
rebuilt three times — and states outright that build numbers are a git
concept that never appears as an image tag. The rebuilds that matter here
taught the images to prove their own readiness, and nothing observable from
outside distinguishes them: the healthcheck's command string is identical
across builds, only the implementation inside changed. testcontainers will
not re-pull a tag it already holds, so a warm cache would silently run the
build whose readiness this suite no longer waits for. The digest is what
makes that impossible; the tag is kept for readability.

Never use the sliding `latest` / `sim` / `seeded` tags. They follow the
highest stable upstream version, so the next upstream release would become a
controller-version jump hiding behind a tag that looks like a variant
selector.
"""

NETWORK_VERSION = "10.6.109"
UOS_VERSION = "5.1.42"
# The build behind each version pin, for the error message when a stale local
# image is what actually booted.
NETWORK_BUILD = "10.6.109-2"  # rev e016b11
UOS_BUILD = "5.1.42-9"  # rev 2a87966, bundles Network 10.6.109
# unifi-emu, which releases the herder binary and the synthetic device image
# from one tag. The binary carries its matching image reference compiled in,
# so pinning the version pins both halves and neither can float. No digest:
# a unifi-emu release tag is immutable, never rebuilt in place.
EMU_VERSION = "0.6.0"

SEEDED_DIGEST = "sha256:8c28580d7dc0b1988e1b224a3496adfccdf8f06f44b795082b4271d6c766d349"
SIM_DIGEST = "sha256:d80a24228de03f9d301dfbb845ebec9d641cff7b9a52645b2c6abd4540cd50a6"
UOS_DIGEST = "sha256:880ff4aab1033eb6aea10db89a55a7498ae2d6fc181628656034f8b70714e5d8"
UOS_SEEDED_DIGEST = "sha256:5adb8b76dd504cb1793554417398a03c5d39fd0f674c618c05ef39d55f045afd"

SEEDED_IMAGE = f"ghcr.io/jamesbraid/unifi-network:{NETWORK_VERSION}-seeded@{SEEDED_DIGEST}"
SIM_IMAGE = f"ghcr.io/jamesbraid/unifi-network:{NETWORK_VERSION}-sim@{SIM_DIGEST}"
UOS_IMAGE = f"ghcr.io/jamesbraid/unifi-os-server:{UOS_VERSION}-sim@{UOS_DIGEST}"
EMU_SYNTHETIC_IMAGE = f"ghcr.io/jamesbraid/unifi-emu:{EMU_VERSION}"
# The owner-seeded UOS variant: headless 443 login (unifi-core /api/setup),
# real empty site, no 7443 direct port. Its own flavor, distinct from the
# -sim UOS above — the native-dialect (443) test target.
UOS_SEEDED_IMAGE = (
    f"ghcr.io/jamesbraid/unifi-os-server:{UOS_VERSION}-seeded@{UOS_SEEDED_DIGEST}"
)

# UniFi OS Server 6, the Network 11 line. Its own version pin: UOS 6 is a
# release candidate bundling a different Network major, so it moves
# independently of the UOS 5 pin above. The `rc-` tags are what
# unifi-containers publishes for a release candidate; like every other tag
# here they are pinned by digest.
UOS6_VERSION = "6.0.21"
UOS6_BUILD = "6.0.21-8"  # rev 2a87966
# The Network app each UOS 6 image runs. -rc-seeded boots straight onto
# Network 11; -rc-upgrade boots onto the 10.6 release with 11 staged beside
# it, because Network 11 re-keys object ids only when it migrates an existing
# 10.x database, which a fresh install never shows.
UOS6_NETWORK_VERSION = "11.0.104"
UOS6_UPGRADE_FROM_VERSION = "10.6.109"

UOS6_SEEDED_DIGEST = "sha256:6f3277296df59ee35ad12aa8c5aca079a7347459c919376fb2974ff0e9a7f81e"
UOS6_UPGRADE_DIGEST = "sha256:a0f24d1ddb152ffb0de3a6cd3e179258d146142995128c27aa7d621ff48b074d"

UOS6_SEEDED_IMAGE = (
    f"ghcr.io/jamesbraid/unifi-os-server:{UOS6_VERSION}-rc-seeded@{UOS6_SEEDED_DIGEST}"
)
UOS6_UPGRADE_IMAGE = (
    f"ghcr.io/jamesbraid/unifi-os-server:{UOS6_VERSION}-rc-upgrade@{UOS6_UPGRADE_DIGEST}"
)

#: Port the images serve their readiness verdict on: GET /readyz, 200 once
#: ready and 503 until then. Same probe the healthcheck runs, reachable by a
#: caller that did not start the container and so cannot read docker's verdict.
READYZ_PORT = 9099
READYZ_PATH = "/readyz"

# The provider under test, pinned for the same reason the images are. An
# unpinned `source` resolves to whatever the registry serves that day, so a
# scenario's result would depend on the date it ran, and the parked write
# scenarios would keep citing a version nothing held them to.
#
# The source is fully qualified because the fork is published only to
# registry.terraform.io; the OpenTofu registry has no jamesbraid namespace.
# Both darwin_arm64 and linux_amd64 are published, so local Colima runs and
# the CI step both resolve.
PROVIDER_SOURCE = "registry.terraform.io/jamesbraid/unifi"
# 0.116.0 is the first release that supports Network 11: it imports a UUID
# handle, re-homes a re-keyed object, and refuses a stale id with an error.
# 0.116.1 also accepts a value the controller fills on update. A tag is not
# enough to move this pin; `tofu init` installs only what the registry lists.
PROVIDER_VERSION = "0.116.1"
# The release sites ran before Network 11. The scenario that rekeys state an
# older release wrote adopts with this one, then moves to PROVIDER_VERSION.
PROVIDER_UPGRADE_FROM_VERSION = "0.114.0"
