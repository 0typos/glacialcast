# Positions

| id | position | confidence | revisions | last challenged | evidence |
|----|----------|------------|-----------|-----------------|----------|
| P1 | Start idle at login. Share selected screens by invitation. Auto-approve the configured LAN. Follow keyboard focus until pinned. All admitted viewers can rewind the current share within a storage budget. | firm | 5 | 2027-01-01 | [P1 eye test](#p1-eye-test) |
| P2 | Lead with `uv run scripts/install.py` for a no-sudo user install from source or an extracted archive. Keep RPM and DEB available. | firm | 0 | 2027-01-02 | [P2 eye test](#p2-eye-test) |
| P3 | Save independent two-second files on request. Preserve focus, all screens and pointer motion for a browser. Allow one-way file delivery and optional MP4 or DASH export. | firm | 0 | 2027-01-02 | [P3 eye test](#p3-eye-test) |

## P1 eye test

The user service starts idle. Only the viewer listener is behind the local
HTTPS proxy. Each browser needs the current invitation. Browsers on the
configured LAN join immediately. Other allowed viewers display a code to
match with the presenter. The desktop page and CLI control the same service.
Settings persist. Invitations, approvals and temporary playback last only for the share.
The publisher keeps changes in memory by default. The presenter can set
a temporary disk budget for earlier pictures. Neither mode imposes a time
limit. A browser joining at 10:20 can replay from 10:00 if the share and
retained history go back that far. Stop clears the whole window.

| From the desktop with `gcpub share ui` | From a terminal or SSH |
|---|---|
| Save the viewer address, selected outputs and picture rate | `gcpub share set --origin https://desk.example --all-monitors --fps 1` |
| Allow up to 2 GiB of temporary playback on disk | `gcpub share set --playback-disk-mib 2048` |
| Auto-approve a LAN | `gcpub share set --auto-approve 192.168.1.0/24` |
| Start sharing and copy the link | `gcpub share start` |
| Check requests and approved browsers | `gcpub share status` |
| Approve a matching code | `gcpub share approve 438152` |
| Disconnect one browser | `gcpub share revoke 438152` |
| End the session for everyone | `gcpub share stop` |

| Action | Follow | Pinned to DP-3 |
|---|---|---|
| Niri moves keyboard focus to DP-1 | Show DP-1 | Keep DP-3 visible and mark DP-1 active |
| The pointer moves on DP-3 | Keep DP-1 visible | Move the pointer over the last picture of DP-3 |
| The viewer selects Follow | Keep DP-1 visible | Switch to DP-1 |

The player starts in Follow with compact screen tabs. Tapping the picture
hides both toolbars. Tapping again restores them.

On a virtual Wayland display with a moving pointer and a 1 fps picture,
the existing publisher delivered one position per second to the gateway.
Two loopback trials with a separate pointer response each delivered about
59.5 positions per second while image requests waited 850 ms. This measures
receipt, before browser rendering.

## P2 eye test

Run the same command at either root. A checkout builds the publisher.
An extracted archive uses its bundled binary without a Rust toolchain.
Both install the browser service for the desktop user and leave running
shares alone. Package installs continue to use the system package manager.

## P3 eye test

Start with **Record this share** checked. Deliver file 3 before file 1.
A browser approved on the receiving host can watch file 3 immediately,
rewind to file 1 when it arrives, and see a gap where file 2 belongs.
Deliver file 2 while paused in the gap. Its picture appears without moving
the playhead. Pin a different screen and return to Follow. The original
publisher can stop and the saved files still play offline. Start a new
share normally and confirm it creates no recording. Only the publisher's
managed files rotate against the combined byte limit.
