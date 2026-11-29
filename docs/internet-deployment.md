# Internet deployment

Expose the two native TCP listeners directly or through a TCP load balancer:
publisher port 8900 and viewer port 8899. HTTP, HTTPS, WebSocket, reverse-proxy
headers, browser cookies, and Caddy are not part of the native protocol. Noise
XX encrypts and mutually authenticates each connection; stream ciphertext has
an independent publisher-to-viewer security boundary.

For an Internet relay, admit only your own devices. List their device keys, one
per line, in a file the relay can read:

```sh
ssh desk gcpub identity   >> /etc/glacialcast/allowed-devices
gcview --identity         >> /etc/glacialcast/allowed-devices
```

```toml
[access]
mode = "allowlist"
devices_file = "/etc/glacialcast/allowed-devices"
```

The relay rereads the file within a second of a change. A device removed from
it has its subscriptions ended within a second and nothing further it sends is
acted on. A file with a malformed line is rejected whole and the previous list
stays in force, but an empty file is a valid list that admits nobody: replace
the file atomically (write a new file, then rename it) rather than truncating
it in place. A certificate authority is the alternative
when devices are enrolled by someone other than the relay operator; that mode
is `signed`:

```toml
[listeners]
publisher = "0.0.0.0:8900"
viewer = "0.0.0.0:8899"

[retention]
bytes_per_stream = 104857600
seconds_per_stream = 86400

[limits]
max_connections = 256
handshake_seconds = 10
idle_seconds = 120
live_channel_items = 32
max_streams = 1024
max_streams_per_publisher = 16
max_objects_per_group = 4096
max_group_bytes = 67108864
max_envelopes_per_group = 128
max_total_bytes = 10737418240
max_publisher_bytes = 1073741824

[access]
mode = "signed"
authority_file = "/etc/glacialcast/relay-ca.pub"
revocations_file = "/etc/glacialcast/relay.crl"
```

Keep config, CA material, relay identity, SQLite state, and device credentials
as bounded regular files on local storage. Secret files and directories must
not be group/world accessible. Back up the relay Noise key if clients rely on
TOFU; replacing it otherwise requires every device to explicitly forget and
relearn the relay.

Create the CA offline, have `gcpub` and `gcview` create role-specific signed
requests, issue credentials offline, and install only the public CA and signed
revocation list at the relay. Credentials are bound to the requested role,
application identity, and Noise static key. The relay hides the catalog until
credential validation succeeds. Distribute an explicit relay Noise pin when
possible; TOFU is intentionally the low-friction fallback.

Public admission is a supported policy. It reveals stream names and lets any
Noise peer connect, but does not reveal media keys. Publisher approval remains
separate. With publisher policy `required`, a malicious relay cannot substitute
a viewer because both endpoints must confirm the same signed transcript. With
publisher policy `open`, the relay can request a content-key envelope by
design.

Firewall each listener to the populations that need it. The relay also enforces
configured connection, timeout, stream, group, envelope, per-publisher, and
global-storage limits; size these below the host's actual capacity. Monitor disk
consumption and repeated credential failures, and keep host time synchronized
for credential and revocation validity. A
malicious relay can censor, delay, replay, and observe sizes/timing; E2EE does
not provide availability or traffic-analysis resistance.

Revoking relay admission requires atomically replacing the configured signed
CRL. The relay checks for a new list every second, verifies it before replacing
the last valid list, and disconnects an affected active subscription within one
second. Invalid, missing, expired, or wrong-authority replacements fail closed
to the last valid list. Revoking stream access uses `gcpub revoke VIEWER`, with
`--stream STREAM_UUID` to revoke one stream's grant only; the
running publisher detects the approval-state change, rotates the
content key immediately, and forces an IDR. Keys already delivered cannot be
clawed back.
