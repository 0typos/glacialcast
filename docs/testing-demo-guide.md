# Testing and demo guide

## Automated gates

Normal changes run:

```sh
scripts/verify-quality.sh standard
```

Protocol, security, storage, publisher, or viewer changes run:

```sh
scripts/verify-quality.sh full
```

The standard profile checks formatting, workspace tests, strict Clippy,
rustdoc, dependency policy, shell syntax and lint, and that every fuzz target
still compiles. The full profile adds the native process/protocol E2E gate and
release archive validation.

`scripts/verify-packaging.sh` runs the archived installer in a temporary
home without Cargo or a desktop session. It checks the installed binary,
the user service, a previous manual install, repeated installs, settings
preservation and refusal to overwrite custom units or symlinks. It uses
uv when available and otherwise needs Python 3.10 or later.

Parser changes also run:

```sh
GLACIALCAST_FUZZ_SECONDS=30 scripts/verify-fuzz.sh
```

`verify-native-e2e.sh` uses a deterministic 64×64 OpenH264 test source. It
starts real `gcrelay`, `gcpub`, and `gcview --headless` processes with unique
temporary state and loopback ports. The viewer is authorized by exchanged
device keys, decodes across a key rotation, and must stop decoding once revoked.

## Direct browser sharing

The opt-in graphical gate uses a temporary home, a private bus and PipeWire
server, three headless Mutter outputs, scripted Niri workspace events and
Caddy on loopback. Only the temporary browser profile trusts the test CA.
The test needs Linux, uv, Python with PyGObject, GTK 4,
Cairo and dbus-python, dbus-broker, systemd tools, PipeWire, WirePlumber,
Mutter, Caddy, NSS certutil, and the XDG portal and
permission-store executables under `/usr/libexec`. The temporary directory
must support Linux `O_TMPFILE`.

Build the publisher once. The default run uses Chrome or Chromium.

```sh
cargo build --locked --release -p gcpub --target-dir target
uv run --script scripts/verify-share.py
```

For Firefox, install Playwright's Firefox build once and run the same test.
This run does not need Chrome. Each browser uses a fresh profile and checks
the setup and viewer pages, including SVG, ICO and home screen icons.

```sh
uv run --with playwright playwright install firefox
uv run --script scripts/verify-share.py --firefox
```

The gate checks that a failed systemd notification leaves no stale endpoint
and a successful one permits an immediate `gcpub share status`. Opening the
HTTPS site without an invitation must show **Invitation required**. The
test sets picture quality and a 16 MiB playback budget on the desktop page,
checks CLI status and starts sharing. A second setup page with unsaved
edits must show the active settings. A touch-enabled viewport waits for
approval, follows keyboard focus, pins a monitor, zooms and hides both
toolbars in portrait and landscape. The tabs must fit at 320 pixels wide.
Chrome also checks pinch zoom and one-finger pan using its DevTools protocol.
The viewer pauses across a redraw and rewinds. A later
viewer uses keyboard shortcuts to seek to the beginning while the first
stays live. With a marker redrawn at 20 Hz, the gate counts decoded
pictures and visible cursor changes over three seconds. At 1 picture per
second it requires 2–4 pictures and more than 39 distinct cursor positions
per second. Pausing a static picture must avoid
a duplicate request. The pointer hotspot must stay aligned after zooming.
Revocation must clear the picture and Stop must close the unnamed file.
Both browsers also run the recording checks below.

After an idle restart the gate checks that the disk setting persisted,
switches to memory only and uses the XDG desktop portal with a test chooser
to grant two real PipeWire streams in one session. Both orientations must
respect the configured longest edge. Removing the sources must end viewing
and reject the old invitation. This ordinary start must leave the set of
saved recordings unchanged.
The host's own Niri, screen lock, GPU readback, mobile browser and network
policy still need separate checks.

For a deployment test use the [private HTTPS setup](internet-deployment.md#private-browser-sharing)
and a harmless desktop. Check all selected screens from an invited LAN phone,
then confirm that a VPN browser waits without receiving names or pixels.
Disconnect a LAN viewer and confirm reopening the link now requires approval
for its address. Stop, confirm the old link fails, and restart the service.
It should retain settings and saved files, start idle and have no pending
requests or temporary playback.

### Recording and video checks

The gate opts in to recording the three virtual screens with a separate
32 MiB limit. It copies finished files during capture, downloads the
standalone player and checks it against the CLI output. The browser opens
one file alone, then files out of order, without making HTTP requests. It
checks focus changes, pinning and recovery across a gap. During two seconds
of offline motion, the cursor must show over 39 distinct positions per
second while following the focused screen.

An approved viewer then plays a folder through the service. Revocation
must clear the picture. Following an empty folder must wait for a complete
file. A truncated file stays hidden until a finished copy fills the gap
under the paused playhead. Removing all files must clear the picture and
adding a new file must resume playback. A separate CLI recording must
finish even when the service receives SIGTERM.

To keep a [playable sample](recordings.md#open-files-offline), choose a
new directory. Add `--video` to export and decode every numbered MP4
and the full DASH presentation. This requires FFmpeg with libx264 or
libopenh264 and ffprobe. The decoded frame counts must match the recorded
intervals at 30 fps.

```sh
uv run --script scripts/verify-share.py --sample "$HOME/GlacialCast-example" --video
```

Open `GlacialCast.html` and select the files under `screens`. The video
outputs are under `mp4` and `dash`. The reported bit rate describes only
the scripted desktop. Check the actual link with representative content.

## Native interactive demo

Follow the [native quick start](native-streaming.md#native-quick-start) to
start a loopback relay, grant the viewer access and publish a screen. For
a synthetic source, replace `--capture wayland` with
`--capture test --width 640 --height 360`. Check the layouts, fullscreen,
stream switching, retained timeline and return to live.

To test the [local browser gateway](native-streaming.md#viewing-and-playback),
close the window and use the same viewer state directory. Confirm the page
plays trusted streams and places the cursor correctly. Requests with a
different `Host` header must receive 403.

For a target-host capture check use `--capture wayland`. Verify the chooser,
screen content, cursor behavior, reconnects and four concurrent streams on
the actual compositor. Verify the viewer in both Wayland and X11 sessions
when claiming support for both.


## Security acceptance

- Change a learned relay key and confirm publisher/viewer fail closed.
- Connect a device that is not on the allowlist, a device on the wrong endpoint,
  and a client naming another device's identity, and confirm the relay reveals
  no catalog to any of them.
- Tamper with descriptors, envelopes, ciphertext, sequence, or stream identity
  and confirm the viewer rejects it.
- Confirm a viewer that was never allowed, or was revoked, decodes nothing.
- Revoke an active viewer and confirm the next group uses a new key and IDR.
- Restart the publisher while retained keys are owed to a newly allowed viewer
  and confirm delivery resumes.
- Confirm files containing identities, approvals, and retained
  keys reject symlinks and non-private permissions.

## Release checklist

- `scripts/verify-quality.sh full` passes.
- Native test and real Wayland capture both display expected pixels.
- Four-stream viewing is responsive; six-tile layout remains usable.
- The release archive contains only `gcpub`, `gcrelay`, and `gcview` binaries.
- Config examples match current CLI help and default ports/retention.
- Any platform without target-host evidence is described as experimental.
