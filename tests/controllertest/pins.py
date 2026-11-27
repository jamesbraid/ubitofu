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
NETWORK_BUILD = "10.6.109-1"  # rev 7878238
UOS_BUILD = "5.1.42-3"  # rev 7878238, bundles Network 10.6.109
# unifi-emu, which releases the herder binary and the synthetic device image
# from one tag. The binary carries its matching image reference compiled in,
# so pinning the version pins both halves and neither can float. No digest:
# a unifi-emu release tag is immutable, never rebuilt in place.
EMU_VERSION = "0.5.5"

SEEDED_DIGEST = "sha256:4f4d6eba226794fbfe6a65b1ff1a5aff403f5227f52066aaf4cca2e1ba2c7520"
SIM_DIGEST = "sha256:31abfadd70d3e3b5911fcfdf574a3782096b5ec942ba1bae7c1385e2d4376cfe"
UOS_DIGEST = "sha256:7ed891df6f5d0f7cdef7a3ba22d9e30f08fa02bb98c0cd0da4fd74579c85bfcb"
UOS_SEEDED_DIGEST = "sha256:ca9b9868cb98ef471443dc5c612236683c834d6e69ab4b60414b1804971500d6"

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
UOS6_BUILD = "6.0.21-1"  # rev fcbcd0f
# The Network app each UOS 6 image runs. -rc-seeded boots straight onto
# Network 11; -rc-upgrade boots onto the 10.6 release with 11 staged beside
# it, because Network 11 re-keys object ids only when it migrates an existing
# 10.x database, which a fresh install never shows.
UOS6_NETWORK_VERSION = "11.0.104"
UOS6_UPGRADE_FROM_VERSION = "10.6.109"

UOS6_SEEDED_DIGEST = "sha256:7311cdf67992168d9d5352ec423e9d5fe4306dba1ae1395ea6ff3e5283d07891"
UOS6_UPGRADE_DIGEST = "sha256:e0d654faec6f8c3da44c7cd509d0f9096070ff8cca98e17d1af2eaadd1b3e9a6"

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
# v0.114.1 is tagged but has no release, so the registry does not list it and
# `tofu init` cannot install it. Check the registry before moving to it.
PROVIDER_VERSION = "0.114.0"
