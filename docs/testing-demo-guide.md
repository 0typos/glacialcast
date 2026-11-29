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
release archive validation. Parser changes also run:

```sh
GLACIALCAST_FUZZ_SECONDS=30 scripts/verify-fuzz.sh
```

`verify-native-e2e.sh` uses a deterministic 64×64 OpenH264 test source. It
starts real `gcrelay`, `gcpub`, and `gcview --headless` processes with unique
temporary state and loopback ports. The viewer is authorized by exchanged
device keys, decodes across a key rotation, and must stop decoding once revoked.

## Interactive demo

In three terminals:

```sh
gcrelay --no-config --data-dir /tmp/glacialcast-demo-relay
gcpub --foreground --no-config --capture test --encoder openh264 \
  --width 640 --height 360 --ingest-addr 127.0.0.1:8900
gcview 127.0.0.1:8899
```

Give the viewer access with
`gcview --trust "$(gcpub allow "$(gcview --identity)")"`, run as the account
that runs the publisher. For the browser gateway, close the window, run `gcview 127.0.0.1:8899 --serve
127.0.0.1:8898` with the same state directory, and confirm the page plays each
trusted stream, draws the cursor where the pointer is, and that a request with
another `Host` header receives 403. Exercise layouts
1/2/4/6, Enter/Escape fullscreen, left/right stream switching, retained slider,
and return-to-live.

For a target-host capture check, replace `--capture test` with
`--capture wayland`. Confirm the portal chooser, image content, cursor behavior,
reconnect behavior, and four concurrent streams on the actual compositor. The
viewer should be checked in both Wayland and X11 sessions when support for both
is claimed. These environment-specific observations are not inferred from a
headless CI run.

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
