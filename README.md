# GlacialCast

Share a Linux Wayland desktop with a phone or laptop on your LAN or VPN.
By default, GlacialCast sends up to one picture per second per screen and
updates the pointer independently. Viewers open a private link in their browser.

## Share in a browser

**Viewers** open the invitation in a browser. Firefox and Chrome have
[passed the Linux viewer tests](docs/support-matrix.md#direct-browser-sharing).
No extension, account or player installation is needed.

**Presenters** need Wayland, PipeWire, a systemd user session and private
HTTPS. From a [source checkout or extracted archive](docs/internet-deployment.md#from-a-checkout-or-archive),
install the publisher and its user service as the desktop user, without sudo.

```sh
uv run scripts/install.py
export PATH="$HOME/.local/bin:$PATH"
```

The archive needs no Rust toolchain. [RPM and DEB packages](docs/internet-deployment.md#from-a-package)
include the service and skip the installer. Set up the
[private HTTPS proxy](docs/internet-deployment.md#private-browser-sharing)
and run these commands once in your desktop session.

```sh
systemctl --user daemon-reload
systemctl --user enable --now glacialcast-share.service
gcpub share status
gcpub share ui
```

The service starts **Idle** at login. It captures nothing until you start a share.

1. Set **Viewer address** to the private HTTPS origin, such as
   `https://desk.example`. To admit LAN invitees automatically, enter your
   trusted IPv4 subnet under **Auto-approve on LAN**. Leave it blank for
   manual approval.
2. On Niri, select the screens to share. Choose **Start sharing**. Other
   Wayland desktops prompt for screens at this point.
3. Use **Copy link** and send the invitation privately. For each manual
   request, match the code in the viewer's browser before choosing **Approve**.

Every admitted browser can rewind through the retained part of the current
share, including time before it joined. **Stop sharing** clears the link,
approvals and temporary playback. Settings and explicitly saved recordings
survive restarts.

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
| End the share and clear temporary playback | `gcpub share stop` |

To admit invitees on a trusted LAN automatically, set your actual subnet
while idle, for example `gcpub share set --auto-approve 192.168.1.0/24`.
Every viewer still needs the link. Use `gcpub share set --auto-approve off`
to require approval for everyone. The [settings example](packaging/share.toml.example)
lists the defaults and storage path.

`gcpub share set --playback-disk-mib 2048` allows up to 2 GiB
on disk. Set it to `0` for memory only. Adjust the picture size and detail
with `gcpub share set --max-edge 1920 --jpeg-quality 85`.

### Save and transfer a share

Check **Record this share** before starting, or run `gcpub share start --record`.
The local page and `gcpub share status` show the recording folder. Each
numbered `.gcast` file plays on its own and contains up to two seconds of
all shared screens, pointer motion and focus. These files are **unencrypted**.
The oldest files rotate at 2 GiB across saved shares by default. Change
that budget with `gcpub share set --recording-disk-mib 4096` while idle.

* **Offline** — choose **Download offline player** in the local page. Open
  it in Chrome or Firefox and select one or more files from the same folder.
* **Live from another host** — deliver completed files into a dedicated
  folder and run `gcpub share replay /path/to/inbox --follow` there. Send
  viewers the new private invitation.
* **Video players** — export standalone MP4 clips or a static MPEG-DASH
  presentation with FFmpeg.

See [recordings and one-way delivery](docs/recordings.md) for the commands,
storage behavior and bandwidth trade-offs.

## Native encrypted streaming

For end-to-end encrypted streaming through a relay or a multi-stream viewer
window on Wayland or X11, see the [native setup guide](docs/native-streaming.md).
Running `gcpub` without a subcommand starts the native publisher. The browser
service uses `gcpub share` and works without a relay or a viewer install.

## Verification and documentation

The [browser test guide](docs/testing-demo-guide.md#direct-browser-sharing)
covers the isolated Wayland desktop, Chrome and Firefox. It checks approvals,
screen switching, pointer motion and rewind. Run it separately from
`scripts/verify-quality.sh full`, which covers the workspace, native streaming
and the installer in the release archive.

See [architecture](docs/architecture.md), [Internet deployment](docs/internet-deployment.md),
[testing](docs/testing-demo-guide.md), and [compatibility](docs/compatibility.md).
