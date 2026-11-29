# Release operations

Run `scripts/verify-quality.sh full` from a clean checkout, then build the
reproducible archive with `scripts/build-release.sh`. Build installable Debian
and RPM packages with `scripts/build-packages.sh` and inspect them with
`packaging/verify-packages.sh`. The archive contains
`gcpub`, `gcrelay`, `gcview`, configuration examples, operator documentation,
and an SPDX SBOM. The browser gateway's page is compiled into `gcview`; the
archive contains no separate browser assets and no offline viewer.

Deploy the relay first. Preserve its Noise identity and data directory, install
the new `relay.toml`, and verify both listeners. A relay upgraded from a
version that queued pairing requests warns at startup about a `pairing`
directory under its data directory; delete it, since nothing reads or expires
it and it holds viewer identities and network addresses. Version 1 DASH history is moved
to an incompatible quarantine location rather than migrated or deleted.

Then deploy publisher and viewer devices together. Each protocol version is a
clean break from the one before, and mixed-protocol operation is unsupported.
A publisher upgraded from a version that paired through the relay refuses to
start until its earlier approval state is moved aside: delete the state
directory's `config.toml`, move `publisher-state.bin` away, and grant each
viewer again with `gcpub allow VIEWER_KEY`. Back up device identities and
approval state as secrets. Never transfer an offline CA private
key to a relay.

For rollback, stop every current process before restoring a complete, matching
backup of the prior binaries, configuration, identity, approval state, and
relay data. Do not point an older binary at a store already opened by a newer
release. The quarantined v1 store is retained only to permit an operator-led
legacy rollback; the relay cannot translate encrypted media between formats.
