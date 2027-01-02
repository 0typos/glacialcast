# Release operations

Run `scripts/verify-quality.sh full` from a clean checkout, then build the
reproducible archive with `scripts/build-release.sh`. Build installable Debian
and RPM packages with `scripts/build-packages.sh` and inspect them with
`packaging/verify-packages.sh`. Use a fresh output directory for each build
to avoid mixing package versions. The package check needs rpm, ar and tar.

```sh
export GLACIALCAST_DIST_DIR="$(mktemp -d)"
scripts/build-packages.sh
packaging/verify-packages.sh
```

The package build writes SHA-256 checksums. Sites that require signed
RPMs must sign the packages before distribution and regenerate the
checksums after signing.

The archive contains `gcpub`, `gcrelay`, `gcview`, the user installer,
configuration examples, operator documentation and an SPDX SBOM.
The direct sharing pages are built into `gcpub`. The native viewer's
loopback gateway is built into `gcview`.

## Direct browser service

For a first install, follow the [desktop setup guide](internet-deployment.md#install-the-desktop-service).
The desktop runs `glacialcast-share.service` behind its local HTTPS proxy.
Viewers need only a browser. Before upgrading, check `gcpub share status`
and let any active share finish. Restarting the service invalidates the
current link and clears temporary playback. Settings and completed
[recordings](recordings.md) survive the restart. Use the same build for
the service and CLI. A newly installed CLI will refuse to record with
an older service.

For a user install, run `uv run scripts/install.py` again from the new
checkout or extracted archive. It updates the publisher and stock user
unit together. It leaves your settings, systemd drop-ins and running
processes alone. If the installer reports a customized unit, save a copy
outside the unit directory and move local changes into a drop-in with
`systemctl --user edit glacialcast-share.service`. Move the customized
unit aside before retrying. For RPM and DEB installs, use your package
manager to upgrade instead.

Once the current share has ended, load the new service from the desktop
session.

```sh
systemctl --user daemon-reload
systemctl --user restart glacialcast-share.service
gcpub share status
gcpub share ui
```

Confirm `Idle` and the saved settings before starting a new share.

## Native relay and devices

Deploy the relay first. Preserve its Noise identity and data directory, install
the new `relay.toml`, and verify both listeners. A relay upgraded from a
version that queued pairing requests warns at startup about a `pairing`
directory under its data directory; delete it, since nothing reads or expires
it and it holds viewer identities and network addresses. A relay configured
with `mode = "signed"` refuses to start: collect each device's key with
`gcpub identity` and `gcview --identity` into a device list, set
`mode = "allowlist"` with `devices_file`, and delete the certificate authority's
public key, its revocation list, and each device's credential file. Remove
`--native-credential` and `--credential` from any service unit or script; those
options no longer exist. Version 1 DASH history is moved
to an incompatible quarantine location rather than migrated or deleted.

Then deploy publisher and viewer devices together. Each protocol version is a
clean break from the one before, and mixed-protocol operation is unsupported.
A publisher upgraded from a version that paired through the relay refuses to
start until its earlier approval state is moved aside: delete the state
directory's `config.toml`, move `publisher-state.bin` away, and grant each
viewer again with `gcpub allow VIEWER_KEY`. Back up device identities and
approval state as secrets.

For rollback, stop every current process before restoring a complete, matching
backup of the prior binaries, configuration, identity, approval state, and
relay data. Do not point an older binary at a store already opened by a newer
release. The quarantined v1 store is retained only to permit an operator-led
legacy rollback; the relay cannot translate encrypted media between formats.
