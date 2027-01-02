# Compatibility Policy

GlacialCast follows Semantic Versioning beginning with 1.0.

## Direct browser sharing

`gcpub share` serves the settings page and player from the same executable.
Viewers need a [supported browser](support-matrix.md#direct-browser-sharing).
When upgrading, wait for the share to finish. A restart keeps settings
and completed recordings, clears temporary playback and invalidates
invitations and approvals. Reopen the
desktop page with `gcpub share ui` and send a new invitation.

The [recording format](architecture.md#persistent-browser-recordings)
uses the magic `GCR1`. Use the same build for authoring, receiving and
saving the standalone HTML player. Old settings default to a 2048 MiB
recording budget. Capture only persists when explicitly requested on
Start. Earlier services do not support recording commands or the new
setting. Keep a copy of the matching offline player with archived files.

## Native streaming

Deploy `gcpub`, `gcrelay` and `gcview` from the same release unless a release
note explicitly allows mixing major or minor versions.
Patch releases preserve wire and retained-data compatibility.
Rolling upgrades across minor or major versions require an explicit release
note stating that the combination is supported.

## Versioned boundaries

GlacialCast version-checks each boundary that can otherwise be silently
misinterpreted:

- `PROTOCOL_VERSION` covers bounded Postcard publisher/relay and viewer/relay
  messages carried by Noise XX.
- `STREAM_FORMAT_VERSION` covers canonical signed object headers, AEAD
  associated data, key envelopes, stream descriptors, and codec identifiers.
- Native identity documents, device keys, known-relay state,
  and publisher/viewer private state each carry an independent version.
- The relay stores its catalog and history in SQLite. A release either
  reads the preceding format or documents how it migrates or quarantines
  incompatible data.

The relay cannot translate encrypted media, cursor payloads, or key envelopes
because it has no content key and cannot forge publisher signatures.
Compatibility shims therefore belong at the publisher/viewer boundary, not in
the opaque relay.

## Change rules

An incompatible wire, stream-object, identity, or retained-storage
change requires:

1. a major Semantic Versioning increment and the applicable format constant
   increment;
2. a clear error for the prior version—silent reinterpretation is forbidden;
3. updated architecture, security, deployment, and retained-data documentation;
4. updated golden vectors and bounded parser fuzz targets;
5. full live, malicious-relay, admission, recovery, native-viewer, and
   representative Wayland gates.

Appending a field to a Rust type is not assumed compatible with Postcard.
Changing field or enum-variant order, integer representation, canonical signing
bytes, AEAD associated data, transcript construction, domain labels, key
derivation, nonce construction, timing units, role meaning, or codec identifier
requires the same explicit review.

Additive configuration keys are compatible when old behavior remains safe.
Removing or redefining a key, policy, default, binary, or listener is
incompatible. Removed security-sensitive keys produce actionable errors rather
than being silently ignored.

## Version history

| Release/protocol | Change |
| --- | --- |
| 0.5 / v7 | Browser DASH/CENC format, publisher viewer-key salt, portable `GCO1` objects, and Noise NK publisher ingest. |
| 0.6 / v8 | Native `gcpub`/`gcrelay`/`gcview`; Noise XX relay transports; persistent device identities; native credentials; verified pairing; publisher-signed AEAD stream format v2; HPKE viewer envelopes; H.264 Annex-B payloads. Browser and portable formats are removed. |
| 1.0 / v9 | Production native release. Pairing requests, publisher decisions, durable approvals, and revocations are bound to one exact stream; running publishers apply and reload automatic approval policy. |
| unreleased / v10 | The session hello proves possession of the identity it names. Relays gain allowlist admission by device key. Viewers are authorized only by exchanged device keys; publisher approval policies, the pairing commands, the relay's pairing queue, and the pairing messages are removed, and earlier publisher approval state is refused. Relay-access credentials, the certificate authority commands, and `signed` admission are removed; `allowlist` replaces them. |

Versions 9 and 10 are each a clean break. Earlier peers are rejected before
normal traffic. Version 10 has not been released: every incompatible change
before its release shares that number, so builds from different unreleased
commits may fail against each other in mid-session rather than at the hello.
Deploy all three programs from the same commit.
The relay does not migrate version 1 DASH history. On first v9 startup it moves
the old store to an explicitly named incompatible quarantine path without
deleting it, creates an empty version 2 store, and logs the rollback consequence.

## Golden vectors and fuzzing

Protocol v10 vectors fix a signed stream descriptor, an encrypted stream
object, and the exact session hello for deterministic test keys. No production
secret or random fixture is committed.

Fuzz targets cover every untrusted binary or structured boundary, including
Noise segmentation, device keys, native wire messages, cursor batches, and
H.264 epoch payloads. Parsers must
cover maximum sizes, truncation, trailing data,
unknown versions, invalid enums, inconsistent lengths, and authentication
failure.

Run the bounded suite with:

```sh
GLACIALCAST_FUZZ_SECONDS=30 scripts/verify-fuzz.sh
```

Crashing inputs are retained under `fuzz/artifacts/` and uploaded by the nightly
workflow. Generated corpus growth is not committed automatically.
