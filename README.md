# GlacialCast

Share a Linux Wayland desktop with a phone or laptop on your LAN or VPN.
By default, GlacialCast sends up to one picture per second per screen and
updates the pointer independently. Viewers open a private link in their browser.

## Share in a browser

Install the `gcpub` client package or [build from source](docs/internet-deployment.md#install-the-desktop-service).
Configure the [local HTTPS proxy](docs/internet-deployment.md#private-browser-sharing).
Enable the service as the desktop user in the graphical session.

```sh
systemctl --user enable --now glacialcast-share.service
```

The service starts idle at login. On first setup, wait for `gcpub share status`
to report `Idle`, then open the settings page on the desktop.

```sh
gcpub share ui
```

Enter the HTTPS address, select your screens and choose **Start sharing**.
Copy the link. Match the browser's code before approving it, or set a
trusted LAN subnet for automatic approval while idle.
Every admitted browser can rewind through the retained part of this share,
including time before it joined. **Stop sharing** clears the link, grants
and history. Settings survive restarts.

### Watching and rewinding

**Follow** tracks Niri keyboard focus. Choose any screen to pin it for
your browser and choose **Follow** to rejoin. The dot marks the focused
screen. Pause, drag the timeline or skip ten seconds. **Go live** catches
up. Tap the picture to hide or show the controls, pinch or scroll to zoom,
and drag to pan. **Fit** resets the view. Press `?` for keyboard shortcuts.
Pinning, zoom and playback are independent per browser.

On the publishing desktop, open **Playback**. Keep **Memory only** (about
1 GiB) or choose **Temporary disk** and set **Maximum disk space** in MiB
or GiB. Disk mode stores older pictures in one private, unencrypted temporary
file. The oldest changes drop off as space runs out, with no fixed time
limit. The desktop page shows space used and how far back you can rewind.

### Control the service over SSH

Run `gcpub share --help` as the desktop user. Change settings while idle.
On Niri, save all currently enabled outputs or replace `--all-monitors`
with one `--monitor-name` per output, such as `--monitor-name DP-3`.
On other Wayland desktops, use `--portal` and choose the screens on the
desktop when sharing starts.
Replace `https://desk.example` with your private HTTPS address.

```sh
gcpub share set --origin https://desk.example --all-monitors --fps 1
gcpub share start
gcpub share status
```

Send the link to the viewer. Match the code in `gcpub share status` with the
one in their browser. Use their code in place of `438152`.

| Action | Command |
| --- | --- |
| Approve a request | `gcpub share approve 438152` |
| Decline a request | `gcpub share deny 438152` |
| Disconnect one viewer | `gcpub share revoke 438152` |
| End the share and clear playback | `gcpub share stop` |

To admit invitees on a trusted LAN automatically, set your actual subnet
while idle, for example `gcpub share set --auto-approve 192.168.1.0/24`.
Every viewer still needs the link. Use `gcpub share set --auto-approve off`
to require approval for everyone. The [settings example](packaging/share.toml.example)
lists the defaults and storage path.

`gcpub share set --playback-disk-mib 2048` allows up to 2 GiB
on disk. Set it to `0` for memory only. Adjust the picture size and detail
with `gcpub share set --max-edge 1920 --jpeg-quality 85`.

## Native encrypted streaming

For end-to-end encrypted streaming through a relay or a multi-stream viewer
window on Wayland or X11, see the [native setup guide](docs/native-streaming.md).
Running `gcpub` without a subcommand starts the native publisher. The browser
service uses `gcpub share` and works without a relay or a viewer install.

## Verification and documentation

Run the [direct browser check](docs/testing-demo-guide.md#direct-browser-sharing)
on a Linux host with the listed graphical dependencies. It uses an isolated
desktop and tests approval, screen switching, pointer motion and rewind.

```sh
cargo build --release --locked --bin gcpub
uv run --script scripts/verify-share.py
```

Run `scripts/verify-quality.sh standard` for routine changes. The `full`
profile adds native end-to-end and packaging checks. Run the browser check
separately for changes to direct sharing.

See [architecture](docs/architecture.md), [Internet deployment](docs/internet-deployment.md),
[testing](docs/testing-demo-guide.md), and [compatibility](docs/compatibility.md).
