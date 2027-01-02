# Internet deployment

## Install the desktop service

For direct browser sharing, install **`gcpub` only** on the Wayland desktop.
It includes the player and settings page. You need PipeWire, a systemd user
session and the XDG desktop portal to open the settings page. On Niri the
service can list screens by connector and follow keyboard focus. Other
desktops need a ScreenCast portal with separate cursor metadata.

### From a checkout or archive

Use the same command in a trusted checkout or an extracted release.
Run it as the desktop user. It needs no sudo and leaves running shares alone.
For a first install, choose one source below.

**Release archive.** Choose a build for your architecture and glibc version.
You need the PipeWire, GBM and C++ runtime libraries. No Rust tools are
required. Put the archive and its matching checksum in an empty directory
and run these commands there.

```sh
sha256sum --check glacialcast-v*.tar.gz.sha256 &&
  tar -xzf glacialcast-v*.tar.gz &&
  cd glacialcast-v*/
```

**Source checkout.** Install Rust with [rustup](https://rustup.rs/).
The repository pins the toolchain. The build needs the following system
packages. Skip this step if your desktop already has them.

```sh
# Fedora
sudo dnf install gcc clang clang-devel pkgconf-pkg-config pipewire-devel mesa-libgbm-devel
```

```sh
# Ubuntu
sudo apt install build-essential clang libclang-dev pkg-config libpipewire-0.3-dev libgbm-dev libexpat1-dev
```

**Install.** From the root of the extracted archive or checkout, run

```sh
uv run scripts/install.py
export PATH="$HOME/.local/bin:$PATH"
```

With Python 3.10 or later and no uv, `python3 scripts/install.py` works
without additional Python packages. A checkout checks prerequisites and
builds only the publisher. The installer tests the binary on this host
before installing it in `~/.local/bin/gcpub`. Keep that directory on
your PATH in desktop and SSH sessions.

The user unit goes in `$XDG_CONFIG_HOME/systemd/user` (default
`~/.config/systemd/user`). The installer leaves activation to you. Continue
with [private HTTPS](#private-browser-sharing). For an existing installation,
follow the [upgrade instructions](release-operations.md#direct-browser-service).

### From a package

The RPM and DEB install the publisher and user unit for the system.
Skip the user installer. A unit in your home directory overrides the
packaged one, so avoid mixing installation methods.

Use a build for your architecture and glibc version. Locally built RPMs
are unsigned. If your system requires a signature, use a package from a
trusted signer or [install under your own account](#from-a-checkout-or-archive).
In a directory with one matching desktop package, run the command for your
distribution.

```sh
# Fedora
sudo dnf install ./gcpub-*.rpm
```

```sh
# Debian or Ubuntu
sudo apt install ./gcpub_*.deb
```

The package leaves the service stopped on first install and includes an
offline guide at `/usr/share/doc/gcpub/README.md`. Continue with
[private HTTPS](#private-browser-sharing).

## Private browser sharing

Give the desktop a dedicated HTTPS name that resolves privately on the LAN
or VPN. The following example assumes Caddy is the only proxy and runs on
the same trusted desktop. Replace the hostname, desktop address and client
ranges. Omit the VPN range for LAN-only access.

```caddyfile
desk.example {
    bind 192.168.1.20
    tls internal
    @allowed remote_ip 192.168.1.0/24 10.80.0.0/24
    handle @allowed {
        reverse_proxy 127.0.0.1:8897
    }
    respond 403
}
```

With `tls internal`, each viewing device must trust this Caddy instance's
private CA. If you already have a certificate trusted by your viewers,
use your existing TLS configuration instead. Resolve certificate warnings
before sending an invitation.

Proxy only the viewer listener. The admin port changes on every service
start and stays private. Keep [Caddy's forwarded-header defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults)
with no upstream trusted proxies. Preserve Host and Authorization, pass
streaming responses without buffering and enforce the network allowlist
at the proxy. The publisher checks the origin, HTTPS and a single client
address in loopback, private IPv4, shared address space or IPv6 unique-local
space. Private DNS alone cannot enforce the allowlist.

### Start and verify

As the desktop user in the graphical session, run the following once.

```sh
systemctl --user daemon-reload
systemctl --user enable --now glacialcast-share.service
gcpub share status
gcpub share ui
```

1. Check for `Idle`. In **Viewer address**, enter the exact HTTPS origin
   served by the proxy, including any nonstandard port.
2. Open the bare address from a phone on the allowed network. **Invitation
   required** confirms that the viewer page is reachable without sharing
   any pixels.
3. [Select screens and send an invitation](../README.md#share-in-a-browser)
   or use the [CLI over SSH](../README.md#control-the-service-over-ssh).
   The setup page stays on the publishing desktop.

If startup fails, check `journalctl --user -u glacialcast-share.service -n 30 --no-pager`.
For a different backend port, override the unit's `ExecStart` to run
`gcpub share serve --port PORT` and change the proxy upstream to match.
For an upgrade, [wait for the current share to finish](release-operations.md#direct-browser-service).

### Approval and playback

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

### Recorded files and a second host

Use [recordings and one-way delivery](recordings.md) to save a share or
watch incoming files. The publisher writes into its existing private state
directory. Configure a separate HTTPS origin and approval policy for a
second host. Proxy its viewer listener, including `POST /chunk/{number}`,
with the same restrictions as the live service. Keep the local control
port and filesystem private. Give the transfer process a dedicated
folder visible to the receiving service. The stock unit uses a private
`/tmp`. Its replay reader needs only read access to the recordings.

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
