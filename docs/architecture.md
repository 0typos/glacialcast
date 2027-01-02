# GlacialCast Architecture

## Product contract

For a private LAN or VPN, `gcpub share` serves invited browsers directly
through a local HTTPS proxy. The desktop runs one idle user service until
the presenter starts sharing. Each browser can watch a screen and rewind
independently.

In [native streaming](native-streaming.md), `gcpub` publishes encrypted
streams through `gcrelay` to trusted `gcview` devices.

The first native release is video-only and view-only. It targets Wayland first,
supports X11 viewing where the host stack permits it, and carries H.264 Annex-B
access units. Audio, remote input, portable/offline playback, relay clustering,
and federation are outside the 1.0 contract. The native viewer's loopback
gateway and direct browser sharing have different trust boundaries.

The native publisher uses the XDG Desktop Portal and PipeWire. It samples
changed video at a low rate, encodes H.264 and publishes cursor changes
with the next encoded frame. Each key group's first frame carries the full
cursor state. The relay bounds history by age and bytes. A native viewer
can seek through retained history and return to live playback.

## Direct browser service

`gcpub share serve` starts idle with the graphical session. Once both
loopback listeners are bound and the private control file is in place,
the service signals readiness to systemd. The desktop page and CLI can
then immediately send the same bounded commands to the random admin port
using the per-process token in that file. Only settings persist.
Start freezes the selection and waits for pictures from all sources. Stop,
source loss and service restart end the invitation and all viewer grants.
Only the viewer listener is reachable through the local HTTPS proxy.

Each selected output has one PipeWire capture. A single portal selection
can grant multiple outputs. Each capture opens its own PipeWire connection
under that grant. A paused source can resume, but removing a selected node
ends capture and invalidates access to replay.

Cursor metadata is consumed immediately. A loop timer copies the latest
usable picture even if no new damage arrives, releasing superseded leases
without copying pixels.
The first picture is immediate. Subsequent pictures default to 1 fps
(0.5–15 configurable). The longest edge defaults to 2560 pixels
(320–4096), without upscaling. JPEG quality defaults to 85 (1–100).
Identical encoded pictures reuse the last revision. Niri workspace events
select the active shared connector. A different desktop uses the portal
and viewers can select screens manually.

A browser opens an authenticated streaming POST. Its response carries
newline-delimited JSON for admission, focus, picture revisions, pointer
coordinates and shape changes. The browser fetches only the selected
picture on a separate request. A blocked image decode never blocks pointer
delivery. Each admitted connection has its own bearer grant bound to the
proxy-reported address. Authorization is rechecked on picture and seek
requests. Closing the response drops the grant.

The current share owns one monotonic timeline. Each snapshot references
picture revisions per screen and shares unchanged screen and cursor data.
Live pictures stay in RAM. By default, earlier pictures also stay there.
An estimated 1 GiB history budget covers the in-memory pictures, pointer
data and index in either mode. The publisher evicts the oldest snapshots
first and always keeps the latest state. There is no age cutoff.

A positive `playback_disk_mib` puts superseded JPEGs in one circular file
across all outputs. Linux opens it with `O_TMPFILE | O_EXCL` in the state
directory. It grows on demand to the selected byte limit. Absolute offsets
identify extents even after wraparound. The file writer commits revision
changes in append order. On wrap the timeline drops every snapshot that
needs an overwritten picture. A JPEG larger than the entire budget cuts
history at the next picture. A write failure ends the share.

Disk I/O runs on the blocking pool without holding the timeline or desktop
lock. Reads check the extent before I/O, then recheck the grant, archive
and revision before returning bytes. A stopped share becomes inaccessible
immediately. The kernel releases its file after the last operation closes it.

Each browser can follow recorded focus or pin a screen, pan and zoom
independently. The pointer and picture share a coordinate system. A paused
or delayed playhead clamps to the retained interval. Requests for evicted
revisions fail. New viewers can rewind to the same point as earlier ones.

### Persistent browser recordings

Recording is a per-start choice. The ordinary live path still sends only
the chosen JPEG and streams focus and cursor events separately. An enabled
recorder observes accepted timeline changes. Before applying a change on
an interval boundary it seals the previous file, then seeds the next with
every output's picture, focus and pointer state. A two-second timer also
closes files on idle desktops. The timeline shares immutable image and
cursor buffers with the writer. Up to two sealed files wait behind a
blocking write. A full queue or failed write stops recording and surfaces
a local error. Stop retires access before draining the last short interval.

One writer owns the private `recordings` directory and a new UUID folder
per session. Files are synchronized in a same-directory temporary file
then renamed without replacing an existing name. Rotation uses the total
bytes of completed files across those sessions. It verifies the file and
session before removing the oldest data. Temporary rewind, imported
folders and exported copies are independent of this limit.

Each `GCR1` file contains the following fields in order.

| Field | Representation |
| --- | --- |
| Header | ASCII `GCR1`, then an unsigned 32-bit little-endian JSON length |
| Index | UTF-8 JSON with `session`, one-based `number`, `duration` in ms, `screens`, `focus` and `shapes` |
| Pictures | Concatenated baseline JPEG bytes in screen order, then timestamp order within each screen |
| Checksum | 32 raw SHA-256 bytes over everything before the checksum |

The time origin is `(number - 1) * 2000` ms. Duration is 1–2000 ms.
Each screen has a unique name, pictures with `at` and byte `length`, and
pointers with `at`, optional `[x,y,source_width,source_height]` position
and optional shape index. A null position hides the pointer. Shapes store
width, height, hotspot x and y, and base64 RGBA pixels. Focus entries
are `[at, screen_index_or_null]`. Indices start at zero. Each timeline
starts at zero, in nondecreasing milliseconds strictly below duration.
The last value at a timestamp wins. Maximums are 64 MiB per file, 4 MiB
for its index, eight screens, 4096 entries per timeline, 4096 shapes,
4096 pixels per picture edge and 512 pixels per cursor edge.

A receiver indexes one trusted folder, pinning the session and screen
order. It validates numbered regular files and tracks replacements.
Following rescans every second. Approved `/watch` responses describe the
available time range. Only an admitted browser with the matching grant
and address can POST to `/chunk/{number}`. The handler rechecks the file
and grant after I/O. Two outstanding file responses are allowed per
replay. Each viewer fetches the active file and one ahead, checks the
bytes and runs its own playback clock. It clears stale pixels for gaps.
The [offline player](recordings.md) uses the same parser and controls
with local file selection. FFmpeg runs only on explicit video export.

## Native trust model

The relay is an untrusted store-and-forward peer. It may be malicious: it can
observe metadata, delay, drop, replay, reorder, or invent relay messages. It
must not be able to decrypt screen or cursor content, forge publisher content,
substitute a viewer or a publisher, or strip encryption. Availability
against a malicious relay is not promised.

Publisher-to-relay and viewer-to-relay connections use Noise XX. Clients learn
the relay static key through trust on first use (TOFU) or receive an explicit
pin in configuration or a `glacialcast://` invitation. A learned key change
fails closed until the operator explicitly forgets or replaces it. Noise
protects the two network hops; it is not the stream's end-to-end boundary.

Each publisher and each viewer device owns a persistent identity with separate
Ed25519 signing and X25519 key-encapsulation keys. A publisher signs descriptors,
encrypted objects, and viewer-specific key envelopes. A viewer pins the
publisher identity when the operator trusts that publisher's device key, and
verifies those signatures itself. Relay validation is only an early corruption
check.

```text
publisher                    untrusted relay                     viewer
    |<-------- Noise XX ---------->|<---------- Noise XX ---------->|
    |                                                                |
    |<---- device keys exchanged out of band, never via the relay --->|
    |                                                                |
    |---- signed AEAD ciphertext + viewer-specific HPKE envelopes --->|
    |                                                                |
    +---------------- end-to-end confidentiality ---------------------+
```

## Relay admission and viewing approval

Relay admission is separate from publisher-controlled viewing approval.

Every client proves it holds the identity it names: its first message carries
that identity's signature over the role and both Noise static keys of the
session. A peer cannot name another device to hold its streams, fetch its key
envelopes, or pass an allowlist.

A relay operates in one of two modes:

- `allowlist`: admit only the device keys listed in an operator-maintained
  file, each on the endpoint its role names. The relay reloads the file within
  a second of a change; a removed device's subscriptions end within a second and
  nothing further it sends is acted on.
- `public`: accept any Noise client and expose stream metadata. This does not
  grant a content key.

A publisher approves viewers by device key only. There is no approval policy
and the relay takes no part in approval.

## Device-key exchange

An operator with a trusted channel to both machines, such as SSH, exchanges two
public keys. `gcview --identity` prints the viewer's public identity as a
one-line device key. `gcpub allow KEY` records a grant for it, by default for
every stream that publisher sends, and prints the publisher's device key.
`gcview --trust KEY` records that publisher as trusted, and the viewer then pins
each stream that publisher signed when it first appears in the catalog. The
relay takes no part and nothing secret is in transit. A key's prefix names its
role, so a publisher key cannot be allowed as a viewer.

A grant is per device, covers every stream unless it names one, and is permanent
across IP and relay changes. `gcpub revoke KEY` removes every grant the device
holds; a grant for every stream cannot be narrowed by revoking one stream.
`gcview --distrust KEY` stops trusting a publisher and forgets its stream pins.
A trusted publisher can claim any stream identifier the viewer has not already
pinned to someone else.

## Stream encryption and authenticity

Every stream consists of keyframe groups. A group starts at an IDR and uses an
independent random content-encryption key. The normal keyframe target is about
four seconds; revocation immediately ends the current group, creates a new key,
and forces an IDR.

Codec configuration, H.264 access units, and cursor batches are AEAD-encrypted.
Canonical object headers are associated data and include version, publisher,
stream, epoch and key-group identities, sequence, timing, kind, random-access
state, codec identifier where applicable, ciphertext length and hash, and a
nonce. The publisher signs the canonical header and ciphertext hash. Nonce
uniqueness is an explicit protocol invariant. There is no plaintext stream
variant and a viewer never accepts a downgrade.

For every approved viewer, the publisher seals the group's content key into an
RFC 9180 HPKE envelope. The signed envelope binds publisher, recipient, stream,
epoch, key group, and key identifier. Per-viewer envelopes are intentionally
simple; the expected upper end is about twenty concurrent viewer devices.

The relay stores ciphertext and envelopes together and evicts them as one
group. An already approved viewer can therefore reconnect and play retained or
live content while the publisher is offline. The publisher privately retains
recent group keys and byte/time accounting so it can generate historical
envelopes for a newly approved viewer. History is selected newest-first in
complete groups, independently per stream, and stops when either configured
limit is reached. Defaults are 100 MB and 24 hours per stream.

History envelope generation is asynchronous: live playback may start first and
older authorized groups appear afterward. Revocation prevents future access,
but cannot retract content or keys already delivered to the viewer.

## Native stream protocol

Protocol version 10 uses bounded Postcard control messages over segmented Noise
records. Stream-object format version 2 replaces MPEG-DASH and fMP4 packaging.
The outer media profile has an explicit codec identifier so a later codec does
not require redesigning routing, history, or subscriptions; H.264 Annex-B is
the only 1.0 codec.

Initial object roles are:

- a signed stream descriptor containing public name/source metadata;
- an encrypted epoch descriptor containing codec configuration and dimensions;
- an encrypted media object containing one timestamped H.264 access unit;
- an encrypted compact cursor batch;
- viewer-addressed key envelopes indexed alongside their group.

The relay listens for publishers on port 8900 and viewers on port 8899 by
default. The viewer uses one control connection and one connection per active
subscription, avoiding head-of-line blocking between streams. A subscription
may start live, at the oldest retained group, or at an explicit sequence/time.
The relay catches up from durable storage and then changes gaplessly to a
broadcast tail. A lagged consumer re-anchors from storage instead of silently
losing objects.

All inbound lengths, counts, labels, dimensions, timestamps, and enum values
are bounded and validated before allocation or state mutation. Unknown versions
and codecs fail closed. Canonical decoders reject truncation and trailing data.

## Capture, decoding, and presentation

The publisher retains the portal/PipeWire capture, OpenH264 encoding, and cursor
metadata machinery. It samples the screen on a fixed schedule at the requested
rate. When the compositor sends no new buffer for the idle heartbeat, it encodes
the held picture again rather than treating silence as a failed stream; a
cursor that moves over an unchanged screen does the same on the next frame tick.
The first frame of every keyframe group is followed by the full cursor state,
including the image while the cursor is visible. Native
media publication uses H.264 Annex-B access units directly rather than wrapping
frames in fMP4. Video and cursor share the publisher's media clock: 90 kHz ticks
since the Unix epoch, strictly increasing within a run, so a viewer with a
synchronized clock can measure capture-to-display delay.

`gcview` separates a GUI-independent session/decode/timeline core from an
eframe/egui shell. Tokio networking and one OpenH264 decoder per active stream
run on background workers. Channels deliver copied RGBA frames and
state changes to the UI, which maintains one texture per tile and paints the
cursor independently.

The viewer provides 1, 2, 4, and 6-stream layouts. It is performance-gated for
four concurrent streams, supports the six-tile layout, and imposes no protocol
stream-count limit. Any tile can become fullscreen. Keyboard controls select a
visible tile, enter/leave fullscreen, and move to the next or previous active
stream. Retained playback has a timeline and an explicit return-to-live action.
The catalog and key inbox refresh periodically. A disconnected subscription
reconnects with bounded backoff from its last decrypted sequence, while both
ciphertext awaiting a key and the in-memory group-key cache have hard limits.

`gcview --serve ADDR` runs the same session code without a window, as a browser
gateway. The gateway is an ordinary viewer device: it holds the identity and
content keys, verifies and decrypts every object, and forwards H.264 access
units undecoded to a page it serves, which decodes them with WebCodecs. The
relay sees neither the page nor plaintext. A browser that joins receives each
stream's newest keyframe group and then live objects; one that falls a full
queue behind is disconnected and rejoins at the newest group. The gateway does
not authenticate browsers, so it binds loopback addresses only and refuses a
request whose `Host` is not that listener. It serves live video for the streams
of publishers the viewer trusts, draws the cursor over each, and shows its
capture-to-display delay; history remains in the window.

On first sight of a stream signed by a publisher the operator trusted, the
viewer durably pins that publisher identity to the exact stream. A catalog entry that later presents the same
stream under another identity is hidden; relay TOFU and catalog metadata cannot
silently replace the publisher-to-viewer trust decision.

## Retention and durability

The relay uses SQLite WAL storage with full synchronization, atomic object and
envelope transactions, fsync-backed acknowledgement, idempotent retry, bounded
regular-file reads, symlink refusal, startup recovery, and monotonic high-water
marks. Configured hard limits bound concurrent connections, handshake and idle
time, live queues, stream counts, group objects and bytes, envelopes, and
global/per-publisher storage. Limit violations reject the transaction without
advancing the stream high-water mark. Retention is per stream and
evicts complete decodable keyframe groups when either the age or byte limit is
exceeded. Cursor objects and key envelopes cannot outlive their media group.

Envelope indexes are also durable, bounded, and safe under crash/replay. Acknowledgement means the corresponding object and
catalog transaction are durable, not merely queued in memory.

Version 1 DASH history is not migrated. A v9 relay detects it, moves it to an
explicit incompatible quarantine path without deleting it, and starts a new
version 2 store.

## Local state and metadata exposure

Secret identity, approval, revocation, and retained-key state uses private
regular files with mode `0600`, `O_NOFOLLOW`, bounded reads, atomic replacement,
and directory fsync. Stable private advisory-lock files serialize publisher
state transactions; only one publishing process may own a state directory.
Multi-monitor key history is merged per stream, and retained-key
authorizations are persisted in an idempotent outbox before network delivery. Relay known-host records use the same discipline. Encrypted
state export/import is deferred.

The relay necessarily learns publisher and stream existence, display names,
viewer and publisher network addresses, connection and request timing,
ciphertext sizes, viewer recipient identifiers for envelopes, and requested
streams. Traffic-analysis resistance is not claimed. A malicious relay may
censor service or lie about availability; signed timestamps, sequences, and
publisher heartbeats let the viewer label stale data but cannot restore
availability.

## Runtime dependency boundary

Direct sharing uses PipeWire, JPEG pictures and a separate cursor. A browser
with canvas and streaming fetch support can view the share. The desktop
opens its local settings page through the OpenURI portal.

The native publisher loads OpenH264 at runtime. The native `gcview` window
uses egui/winit and a built-in OpenH264 decoder. Its optional loopback browser
gateway requires WebCodecs H.264 decoding. Cryptography uses
maintained implementations of Noise XX, Ed25519, RFC 9180 HPKE, HKDF/SHA-256,
and an AEAD; GlacialCast defines composition, canonical messages, and domain
separation but no new primitive.
