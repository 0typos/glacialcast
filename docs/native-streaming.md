# Native encrypted streaming

Use this route for end-to-end encryption through a relay or a multi-stream
viewer window. For an invitation link on your LAN or VPN, use
[direct browser sharing](../README.md#share-in-a-browser).

The native route uses three programs.

- `gcpub` captures Wayland screens, encrypts them end to end, and approves viewers.
- `gcrelay` stores and forwards opaque history without receiving media keys.
- `gcview` is an egui viewer for 1, 2, 4, or 6 streams on Wayland or X11.

There are no shared stream passphrases. Every device keeps an Ed25519/X25519
identity, every relay hop uses Noise XX, and publishers send signed HPKE key
envelopes only to approved viewer identities. A changed relay TOFU key fails
closed. The relay can delay or drop data, but cannot decrypt or forge a stream.

## Native quick start

For a local test, run these commands from the checkout on one desktop.
Build the workspace and start a relay on loopback. Anyone who can reach
this relay can see stream names and publish streams.

```sh
cargo build --locked --release --workspace
target/release/gcrelay --no-config --data-dir ./data \
  --publisher-addr 127.0.0.1:8900 --viewer-addr 127.0.0.1:8899
```

In another terminal, grant the local viewer access and publish the desktop.
The grant persists until revoked.

```sh
target/release/gcview --trust "$(target/release/gcpub allow "$(target/release/gcview --identity)")"
target/release/gcpub --foreground --no-config --capture wayland \
  --ingest-addr 127.0.0.1:8900
```

Open the native viewer in a third terminal.

```sh
target/release/gcview 127.0.0.1:8899
```

## Separate devices

For a deployed relay, [configure the listeners and device allowlist](internet-deployment.md#native-relay).
Use the relay host in place of `127.0.0.1` for both connections. To exchange
public device keys over SSH, run the following on the viewer. This assumes
`gcview` is installed locally and the publishing user can run `gcpub` on `desk`.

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

## Viewing and playback

The native viewer window has **History**, a retained-range slider, **Go**,
and **Live**. For a live-only browser view on that same machine, close the
viewer window first. Run the viewer as a local gateway and open the address
it prints. The gateway decrypts locally and accepts loopback addresses only.
Keep this gateway private.

```sh
target/release/gcview 127.0.0.1:8899 --serve 127.0.0.1:8898
```

Newly allowed viewers receive retained key envelopes newest-first, so older
history can become playable after live playback starts. The catalog refreshes
automatically. Active tiles reconnect from their last decrypted sequence. A
trusted publisher's identity is pinned to each of its streams, and a later
mismatch hides the affected stream.
Replacing a publisher intentionally requires `gcview --distrust OLD_KEY` and
then `gcview --trust NEW_KEY`.

## Native configuration

The [relay settings](../packaging/server.toml.example) in `relay.toml` default to
ports 8900/8899 and 100 MiB or 24 hours retained per stream. `[access]` may be
`public` or `allowlist`. Allowlist mode admits only the device keys in
`devices_file`, one per line as printed by `gcpub identity` and
`gcview --identity`. The relay rereads the file when it changes. The
`[limits]` section bounds connections, handshakes, idle sessions, live queues,
streams, group objects and bytes, envelopes, and global/per-publisher storage.

The publisher reads a private [client.toml](../packaging/client.toml.example).
`history_bytes` and `history_seconds` bound the private group-key history
used to authorize a new viewer. Defaults are 100 MiB and 24 hours.
One publishing process exclusively owns a state directory.
Monitor threads merge per-stream history under a private file lock.
Retained-key delivery to a newly allowed viewer uses a durable retry outbox.
