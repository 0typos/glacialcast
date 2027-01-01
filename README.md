# GlacialCast

GlacialCast shares Wayland screens at low frame rates while the pointer moves
independently. For a phone or laptop on your LAN or VPN, use the publishing
desktop's **direct browser service**. The viewer only opens a private link.

## Share in a browser

Install the client package and [configure the local HTTPS proxy](docs/internet-deployment.md#private-browser-sharing).
Run these as the desktop user in the graphical session.

```sh
systemctl --user enable --now glacialcast-share.service
gcpub share ui
```

The service starts idle at login. Enter the HTTPS address, select your
screens and choose **Start sharing**. Copy the link. Match the browser's
code before approving it, or set a trusted LAN subnet for automatic approval.
Every admitted browser can rewind through the retained part of this share,
including time before it joined. **Stop sharing** clears the link, grants
and history. Settings survive restarts.

Under **Playback**, keep the default **Memory only** (about 1 GiB) or
choose **Temporary disk** and set **Maximum disk space** in MiB or GiB.
Older pictures use one private, unencrypted temporary file. The oldest
changes drop off as space runs out, with no fixed time limit. During the
share, the desktop page shows space used and how much time you can rewind.

The same controls work over SSH as the desktop user. On Niri, save
specific connectors with repeated `--monitor-name DP-3` arguments, or
save all currently enabled outputs. Other desktops use the portal chooser
on the publishing desktop at start. Omit `--all-monitors` there.

```sh
gcpub share set --origin https://desk.example --all-monitors --fps 1
gcpub share set --auto-approve 192.168.1.0/24
gcpub share start
gcpub share status
gcpub share approve 438152
gcpub share revoke 438152
gcpub share stop
```

Use the actual request code from `status`. Use `deny` to decline a request
and `set --auto-approve off` to require approval for everyone. A link is
always required. Change settings while idle. The [settings example](packaging/share.toml.example)
lists the defaults and storage path.

For example, `gcpub share set --playback-disk-mib 2048` allows up to 2 GiB
on disk. Set it to `0` for memory only. Adjust the picture size and detail
with `gcpub share set --max-edge 1920 --jpeg-quality 85`.

**Follow** tracks Niri keyboard focus. Choose any screen to pin it for
your browser and choose **Follow** to rejoin. The dot marks the focused
screen. Pause, drag the timeline or skip ten seconds. **Go live** catches
up. Tap the picture to hide or show the controls, pinch or scroll to zoom,
and drag to pan. **Fit** resets the view. Press `?` for keyboard shortcuts.
Pinning, zoom and playback are independent per browser.

## Native encrypted streaming

The native route uses three programs.

- `gcpub` captures Wayland screens, encrypts them end to end, and approves viewers.
- `gcrelay` stores and forwards opaque history without receiving media keys.
- `gcview` is an egui viewer for 1, 2, 4, or 6 streams on Wayland or X11.

There are no shared stream passphrases. Every device keeps an Ed25519/X25519
identity, every relay hop uses Noise XX, and publishers send signed HPKE key
envelopes only to approved viewer identities. A changed relay TOFU key fails
closed. The relay can delay or drop data, but cannot decrypt or forge a stream.

### Native quick start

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

### Native configuration

The relay reads `relay.toml`; see `packaging/server.toml.example`. Defaults are
ports 8900/8899 and 100 MiB or 24 hours retained per stream. `[access]` may be
`public` or `allowlist`. Allowlist mode admits only the device keys in
`devices_file`, one per line as printed by `gcpub identity` and
`gcview --identity`; the relay rereads the file when it changes. The
`[limits]` section bounds connections, handshakes, idle sessions, live queues,
streams, group objects and bytes, envelopes, and global/per-publisher storage.

The publisher reads private `client.toml`; see
`packaging/client.toml.example`. `history_bytes` and `history_seconds` bound the
private group-key history used to authorize a new viewer. Defaults are 100 MiB
and 24 hours. One publishing process exclusively owns a state directory;
monitor threads merge per-stream history under a private file lock.
Retained-key delivery to a newly allowed viewer uses a durable retry outbox.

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
