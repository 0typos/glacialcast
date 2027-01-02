# Security Policy

GlacialCast carries the contents of someone's screen. A break in it is a break
in whatever they had open, so please treat findings here as sensitive.

## Reporting a vulnerability

Report privately through GitHub's [private vulnerability
reporting](https://github.com/0typos/glacialcast/security/advisories/new). Do
not open a public issue for anything that affects stream confidentiality,
identity validation, relay admission, viewer approval, or object
integrity.

Include the version or commit, platform and compositor, and enough detail to
reproduce. A failing test or script under `scripts/` is the most useful report.

There is no paid bounty or guaranteed response time. Maintainers will
acknowledge actionable reports as capacity permits and coordinate disclosure
before publishing a fix.

## Supported versions

The latest 1.x release and the tip of `main` are supported. Security fixes ship
as patch releases on the current minor line; older minor lines are unsupported
after a newer minor release is available.

## Direct browser sharing

`gcpub share` trusts the publishing desktop, its loopback clients, the local
HTTPS proxy and each admitted browser with plaintext. Use it on a trusted
single-user machine. Keep the [proxy](docs/internet-deployment.md#private-browser-sharing)
private to your LAN or VPN. Local processes can impersonate the proxy.
Anyone with the invitation on an auto-approved subnet can see all selected
screens and rewind before their arrival. A VPN that translates source
addresses into the trusted subnet will also qualify. Leave auto-approval off
where those sources cannot be distinguished.

Treat links, copied terminal output and the desktop control page as private.
The link is a bearer invitation, and the code identifies a pending browser
for the presenter. The browser receives a separate grant only on admission.
Disconnecting it closes access and requires approval for subsequent requests
from that address for the rest of this share. To invalidate the link
everywhere, stop sharing. No action can retract pixels already delivered.

Memory-only playback is subject to the host's swap and memory policies.
Opting into temporary disk playback stores earlier JPEGs in plaintext in
an unnamed, mode 0600 file on the publisher's state filesystem. The kernel
reclaims the file when its last descriptor closes, including on process
exit. This does not guarantee secure erasure. Use memory only if that
storage is unsuitable. A screen lock can hide current pixels while older
pictures remain available. Use Stop to end access before leaving the desktop.

**Record this share** and `gcpub share start --record` save plaintext
files with all selected screens, pointer shapes, motion and focus. Saved
files survive Stop and restart even when temporary playback uses memory
only. An admitted folder viewer can retain entire files for every screen.
Stopping the publisher cannot revoke transferred files, offline playback,
video exports or independent invitations at a receiver.

Use a private transfer path and trusted writers. A file checksum detects
copy damage but does not authenticate its sender. Never serve a recording
directory directly from the proxy. Obtain the offline HTML player from
your installed publisher, separately from incoming data. Set a separate
retention policy for copies and exports. See the
[recording guide](docs/recordings.md).

## Native security boundary

The publisher and approved viewer device are trusted with plaintext. The relay
and network are not. A relay may actively alter, substitute, replay, reorder,
delay, or discard traffic. Publisher-to-relay and viewer-to-relay Noise XX
sessions protect each network hop, while publisher signatures, AEAD stream
objects, and viewer-specific HPKE key envelopes form the separate end-to-end
boundary.

The following properties are in scope:

- **A relay cannot read a protected stream.** Codec configuration, video, and
  cursor data remain encrypted under content keys the relay never receives.
- **Encryption cannot be stripped.** There is no plaintext stream format. A
  viewer rejects missing or invalid signatures, envelopes, AEAD tags,
  versions, identity bindings, and publisher pins.
- **A relay cannot substitute a viewer.** A publisher seals content keys only
  to the viewer device keys its operator allowed; the relay takes no part in
  that exchange.
- **A relay cannot forge a publisher.** Viewers pin the publisher identity from
  a device key the operator trusted, and verify signed descriptors, objects,
  and key envelopes.
- **A client cannot name an identity it does not hold.** The session hello is
  signed by the named identity over the role and both Noise static keys.
- **Allowlist admission fails closed.** Only listed device keys are admitted,
  each on its own endpoint. An unreadable or malformed list keeps the previous
  one. A removed device's subscriptions end within a second and nothing further
  it sends is acted on.
- **Relay admission is not viewing approval.** Being admitted by a relay, in any
  access mode, grants no content key; only `gcpub allow` does.
- **Revocation stops future access.** The publisher durably revokes the viewer,
  rotates the content key, forces a new random-access group, and issues no new
  envelope to that identity.
- **Objects and state fail closed.** Malformed, oversized, truncated,
  noncanonical, cross-stream, replayed-as-live, or unauthenticated inputs are
  rejected before unsafe allocation or state mutation. Private state refuses
  unsafe permissions and symlinks.

Memory-safety faults reachable from a hostile relay, publisher, viewer,
stream object, state file, or retained catalog are in scope. The
bounded fuzz targets exist for those boundaries.

## Deliberate limits

These are design limits rather than vulnerabilities:

- **Public relay admission exposes metadata.** `access.mode = "public"` lets
  anyone enumerate the catalog and publish streams of their own. Content keys
  still go only to viewers a publisher allowed.
- **Already delivered keys cannot be recalled.** Revocation prevents access to
  later key groups. It cannot erase plaintext, ciphertext, screenshots, or
  historical keys a viewer already obtained.
- **The relay learns metadata.** Publisher and stream existence and names,
  peer IP addresses, request timing, ciphertext sizes, envelope recipient
  identifiers, and subscription choices are visible. Traffic-analysis
  resistance is not claimed.
- **A malicious relay can deny service.** It can drop, delay, selectively hide,
  or replay old signed data. Viewers detect invalid or stale claims where the
  signed protocol permits, but GlacialCast cannot force delivery.
- **TOFU does not authenticate an unseen relay out of band.** Manual first
  contact trusts the first Noise key. An invitation or explicit key pin avoids
  that first-contact assumption. Later key changes fail closed.
- **Publisher or viewer host compromise is terminal.** An attacker able to read
  the private `0600` state in either desktop session can access the same screen,
  keys, or decoded content as the application.
- **The browser gateway trusts its machine.** `gcview --serve` forwards
  decrypted video to any process that can connect to its loopback listener,
  including other local users. It refuses non-loopback addresses and requests
  for another `Host`, and it has no browser authentication. A reverse proxy
  or port forward that exposes the listener removes that protection.
- **Exchanged device keys are trusted as given.** `gcpub allow` grants whatever
  viewer key the operator supplies, and `gcview --trust` accepts whatever
  publisher key it is given, so the channel that carries them (SSH, for
  example) must be one the operator trusts. The keys are public; an observer
  learns nothing secret, but a key substituted in transit would be authorised.
- **Viewer identity is per device.** Copying private identity state copies the
  device's authority. Automated identity synchronization and encrypted backup
  are not part of 1.0.
- **Native streaming has no audio, remote input, or offline recording.**
  Saved files belong to [direct browser sharing](#direct-browser-sharing).

## Cryptography

GlacialCast composes maintained implementations of Noise XX, Ed25519, RFC 9180
HPKE with X25519 and HKDF-SHA-256, SHA-256, and an AEAD. Signing and
key-encapsulation keys are separate. Canonical encodings and domain-separation
labels are versioned and covered by golden vectors. Reports about nonce reuse,
weak transcript binding, signature confusion, key substitution, downgrade,
cross-recipient envelopes, or misuse of these primitives are in scope.
