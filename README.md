# GlacialCast

GlacialCast is a native Linux screen-streaming system with three programs:

- `gcpub` captures Wayland screens, encrypts them end to end, and approves viewers.
- `gcrelay` stores and forwards opaque history without receiving media keys.
- `gcview` is an egui viewer for 1, 2, 4, or 6 streams on Wayland or X11.

There are no shared stream passphrases. Every device keeps an Ed25519/X25519
identity, every relay hop uses Noise XX, and publishers send signed HPKE key
envelopes only to approved viewer identities. A changed relay TOFU key fails
closed. The relay can delay or drop data, but cannot decrypt or forge a stream.

## Quick start

Build and start a public-admission relay (stream names are public; media is not):

```sh
cargo build --release --workspace
target/release/gcrelay --no-config --data-dir ./relay-data
```

Publish the desktop:

```sh
target/release/gcpub --foreground --capture wayland \
  --ingest-addr relay.example:8900
```

Connect the viewer:

```sh
target/release/gcview relay.example:8899
```

Give the viewer access by exchanging device keys. With SSH to the publisher's
machine this is one line, run on the viewer:

```sh
gcview --trust "$(ssh desk gcpub allow "$(gcview --identity)")"
```

`gcpub allow` grants that viewer every stream the publisher sends (`--stream
STREAM_UUID` narrows it) and prints the publisher's key. `gcview --trust` makes
the viewer accept that publisher's streams. Both keys are public.

`gcpub revoke VIEWER` removes every grant a viewer holds, and
`--stream STREAM_UUID` only that stream's. An active publisher then rotates the
group key and forces a new IDR before publishing more. `gcpub viewers` lists the
devices that hold a grant.

To watch trusted publishers' streams in a browser instead of the window, run the viewer as a
local gateway and open the address it prints. It shows live video and the cursor,
decrypts locally, and accepts loopback addresses only:

```sh
target/release/gcview relay.example:8899 --serve 127.0.0.1:8898
```

The viewer exposes **History**, a retained-range slider, **Go**, and **Live**.
Newly allowed viewers receive retained key envelopes newest-first, so older
history can become playable after live playback starts. The catalog refreshes
automatically; active tiles reconnect from their last decrypted sequence. A
trusted publisher's identity is pinned to each of its streams, and a later
mismatch is hidden rather than silently accepted.
Replacing a publisher intentionally requires `gcview --distrust OLD_KEY` and
then `gcview --trust NEW_KEY`.

## Configuration

The relay reads `relay.toml`; see `packaging/server.toml.example`. Defaults are
ports 8900/8899 and 100 MiB or 24 hours retained per stream. `[access]` may be
`public`, `allowlist`, or `signed`. Allowlist mode admits only the device keys
in `devices_file`, one per line as printed by `gcpub identity` and
`gcview --identity`; the relay rereads the file when it changes. Signed mode
accepts only CA credentials bound to the device identity, Noise key, role,
validity, and current revocation list. The
`[limits]` section bounds connections, handshakes, idle sessions, live queues,
streams, group objects and bytes, envelopes, and global/per-publisher storage.
In signed mode the relay reloads a valid replacement CRL within one second.

The publisher reads private `client.toml`; see
`packaging/client.toml.example`. `history_bytes` and `history_seconds` bound the
private group-key history used to authorize a new viewer. Defaults are 100 MiB
and 24 hours. One publishing process exclusively owns a state directory;
monitor threads merge per-stream history under a private file lock.
Retained-key delivery to a newly allowed viewer uses a durable retry outbox.

Create and use an offline CA with `gcrelay pki create-ca`, device
`credential-request` commands, `gcrelay pki issue`, and `gcrelay pki revoke`.
Exact arguments are available through `--help`.

## Verification and documentation

```sh
scripts/verify-quality.sh standard
scripts/verify-quality.sh full
scripts/verify-native-e2e.sh
```

The native E2E gate starts real relay, publisher, and viewer-diagnostic
processes, exchanges device keys, decodes across a key rotation, and confirms
that a revoked viewer stops decoding.

See [architecture](docs/architecture.md), [Internet deployment](docs/internet-deployment.md),
[testing](docs/testing-demo-guide.md), and [compatibility](docs/compatibility.md).
