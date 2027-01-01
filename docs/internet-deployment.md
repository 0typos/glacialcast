# Internet deployment

## Private browser sharing

Keep `gcpub share` on the LAN or VPN. Use a dedicated HTTPS origin that
resolves privately to the desktop, with a certificate trusted by the phone.
Only route the viewer backend. The admin port is separate and changes on
each service start. Keep the native `gcview --serve` gateway on loopback.

For example, with Caddy as the only proxy on the same trusted desktop,
replace both ranges with your actual LAN and VPN and bind the site to
your private interface.

```caddyfile
desk.example {
    bind 192.168.1.20
    @allowed remote_ip 192.168.1.0/24 10.80.0.0/24
    handle @allowed {
        reverse_proxy 127.0.0.1:8897
    }
    respond 403
}
```

Keep [Caddy's forwarded-header defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults)
with no upstream trusted proxies. The publisher checks Host, Origin,
HTTPS and exactly one literal client address. Use a dedicated origin,
preserve the Authorization header and allow streaming responses without
buffering. The viewer backend accepts loopback, private IPv4, shared
address space and IPv6 unique-local addresses. The proxy must enforce the
actual network allowlist. Restricting the site only by DNS is insufficient.

### Install the desktop service

The `gcpub` package includes `glacialcast-share.service`. If you installed
the package, skip the build and installation commands below.

For a manual installation from a source checkout, build only the publisher.
The supplied user unit runs `/usr/local/bin/gcpub`. From a release archive,
skip the build and use `bin/gcpub` in place of `target/release/gcpub`.

```sh
cargo build --release --locked --bin gcpub
sudo install -Dm755 target/release/gcpub /usr/local/bin/gcpub
install -Dm644 deploy/glacialcast-share.service ~/.config/systemd/user/glacialcast-share.service
systemctl --user daemon-reload
```

Enable the unit as the desktop user in the graphical session.
For a different backend port, override the unit's `ExecStart` to run
`gcpub share serve --port PORT` and change the proxy upstream to match.

```sh
systemctl --user enable --now glacialcast-share.service
```

On first setup, wait for `gcpub share status` to report `Idle`. Use
`gcpub share ui` on the desktop or the [CLI over SSH](../README.md#control-the-service-over-ssh).

To let LAN invitees join automatically while VPN browsers wait for
approval, configure the LAN subnet while idle. For the example above,
use `gcpub share set --auto-approve 192.168.1.0/24`. Leave automatic
approval off if port forwarding or NAT makes the addresses indistinguishable.

Playback defaults to memory only. To use temporary disk space, open
**Playback** in `gcpub share ui` or run
`gcpub share set --playback-disk-mib 2048` for a 2 GiB limit across all
screens. Use `0` to switch back. Choose a limit that leaves room for other
applications. The file grows as screens change. It requires a writable
filesystem with Linux `O_TMPFILE` support under
`$XDG_STATE_HOME/glacialcast-share` (default `~/.local/state/glacialcast-share`).
If opening fails, the service stays idle. A write failure ends sharing.
Use `gcpub share status` to check usage and retained time. See the
[storage precautions](../SECURITY.md#direct-browser-sharing).

## Native relay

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
it in place. A complete Internet-facing configuration also bounds what admitted
devices can consume:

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
mode = "allowlist"
devices_file = "/etc/glacialcast/allowed-devices"
```

Keep config, the device list, relay identity, and SQLite state as bounded
regular files on local storage. Secret files and directories must
not be group/world accessible. Back up the relay Noise key if clients rely on
TOFU; replacing it otherwise requires every device to explicitly forget and
relearn the relay.

The relay hides the catalog until a device is admitted. Distribute an explicit
relay Noise pin when possible; TOFU is intentionally the low-friction fallback.

Public admission is a supported policy. It reveals stream names and lets any
Noise peer connect and publish, but does not reveal media keys. Viewing remains
separate: a publisher seals content keys only to the viewer device keys its
operator allowed with `gcpub allow`, and a relay cannot add one.

Firewall each listener to the populations that need it. The relay also enforces
configured connection, timeout, stream, group, envelope, per-publisher, and
global-storage limits; size these below the host's actual capacity. Monitor disk
consumption and repeated admission failures. A malicious relay can censor, delay, replay, and observe sizes/timing; E2EE does
not provide availability or traffic-analysis resistance.

Revoking relay admission means removing the device's line from the device list,
replacing the file atomically. Revoking stream access uses `gcpub revoke VIEWER`, with
`--stream STREAM_UUID` to revoke one stream's grant only; the
running publisher detects the approval-state change, rotates the
content key immediately, and forces an IDR. Keys already delivered cannot be
clawed back.
