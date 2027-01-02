# Recordings and one-way delivery

A normal share keeps only temporary playback. **Record this share** saves
every selected screen, pointer movement and focus change in private,
unencrypted files. Anyone who gets the files can watch them. Keep the
recording and transfer folders out of web roots, shared drives and backups
that should not contain screen contents.

## Save a share

Use the [desktop service](../README.md#share-in-a-browser). While idle,
set **All saved recordings** to the combined budget in MiB. Check
**Record this share** and select **Start and record**. The choice applies
once. The CLI equivalent is

```sh
gcpub share set --recording-disk-mib 2048
gcpub share start --record
gcpub share status
```

Copy the folder shown under **Saved files** or beside **Recording** in
the terminal. It is a fresh directory under
`$XDG_STATE_HOME/glacialcast-share/recordings` (normally
`~/.local/state/glacialcast-share/recordings`). Each file has a ten-digit
sequence number. File `0000000003.gcast` covers seconds four through six.
Files are independent, even when nothing changed on the desktop.

Use `gcpub share stop` to revoke access and finish the final, possibly
short file. It prints the saved folder. A normal restart retains completed
files. A crash can lose work still in memory. If writing fails, check
**Saved files** or `gcpub share status` for the reason. An active screen
share can continue after its recorder stops.

The default 2048 MiB limit applies across **all** publisher recording
folders. Each successful write retires the oldest files until the total
fits. Lowering the limit takes effect at the next write. Allow headroom
for one incoming file (at most 64 MiB), filesystem overhead and any
[temporary playback](../README.md#watching-and-rewinding). A file that
cannot fit ends recording. Copy important files elsewhere before they
rotate. There is no retention timer. For very large archives the publisher
tracks up to one million files and the receiver accepts up to one million
directory entries. Use separate archive folders before reaching that limit.

## Open files offline

Choose **Download offline player** on the desktop, or write a new HTML
file from an installed publisher without starting the service.

```sh
gcpub share player "$HOME/GlacialCast.html"
```

Open that trusted HTML file in Chrome or Firefox, choose **Open recording
files** and select one or more numbered files from a single share. They
stay local. The player sorts them, shows gaps, and lets you pause, seek,
pin a screen and return to **Follow**. Reload to select a different set.
Only the HTML file and the selected files are needed on the viewing machine.

## Move files across a one-way link

Use a separate folder for each share on each side. Set `recording` to the
absolute folder printed by the publisher. A file transfer system can read
the finished `.gcast` files directly. If it watches a separate outgoing
folder, use the local helper on the sending machine.

```sh
gcpub share copy "$recording" "$HOME/outbox/session-1" --follow
```

The helper checks complete files once a second, copies newest first and
publishes each destination name atomically. It skips identical files and
refuses to overwrite conflicting ones. Interrupt with Ctrl+C. Omit
`--follow` for one pass. The helper only writes local files. Your transfer
system carries them to the receiver, preserving the ten-digit names. No
reply from the far side is required. Recopy a missing file while its
source still exists.

On the receiving Linux host, start its own
[private browser service](internet-deployment.md#private-browser-sharing)
and configure its HTTPS address and access policy. Use a dedicated,
trusted, service-readable directory outside the unit's private `/tmp`.
It can start empty.

```sh
mkdir -p -m 700 "$HOME/inbox/session-1"
gcpub share set --origin https://desk.example
gcpub share replay "$HOME/inbox/session-1" --follow
```

Send viewers the receiver's new invitation. In the desktop page, enter
the absolute **Recording folder**, check **Follow incoming files** and
choose **Share recording**. This uses the same approval rules as a live
share. It opens no capture and occupies that service's one sharing slot.
Use the original publisher and a separate receiver to run both at once.

The receiver looks for complete files every second. It accepts them in
any order, skips damaged or incomplete files and lets a late file fill a
gap. Each file includes a checksum for damage detection. Only allow
trusted writers. A checksum cannot authenticate a sender. Once playback
begins the receiver stays on that recording. For a finished set, omit
`--follow` to start at the earliest available picture. Stop on the
receiver to end its invitation. Stopping on the sender cannot revoke
copies that have crossed the link.

Both the outgoing folder and the receiver's folder have **separate
retention**. GlacialCast leaves them alone. Configure cleanup at the
transfer system or use filesystem quotas to keep those copies bounded.

### Budget the link

Following aims to play about four seconds behind the latest complete
file. File closure, polling and transfer time add to the delay. A total
of 5–15 seconds is a target when the link can keep up. For a rough
estimate, multiply the bytes in several full files by eight and divide
by their duration in seconds. A 250 kB file every two seconds already
needs 1 Mbit/s before overhead. Measure with your actual desktop.
Busy screens can be much larger than still slides. Reduce the number of
screens, longest edge, JPEG quality or picture rate if needed. Every
two-second file includes a fresh starting picture of every screen.

## Export for video players

Install FFmpeg with the `libx264` or `libopenh264` encoder on the conversion
machine. Choose new output directories. These commands run offline.

```sh
gcpub share export "$recording" "$HOME/clips" --format mp4
gcpub share export "$recording" "$HOME/dash" --format dash
```

MP4 is the default. Open any numbered MP4 directly. Clips preserve the
original file numbers across gaps. For continuous MPEG-DASH, keep
`stream.mpd`, `init.mp4` and all `.m4s` files together. Open the manifest
in a DASH client. The static presentation needs a contiguous range.

Both formats render a single silent H.264 view at 30 fps with the pointer
drawn in. It follows the recorded keyboard focus, using the first screen
when no focus has been recorded. The initial screen determines the
canvas, up to 1920 pixels on the longest edge. Other sizes fit within it.
Keep the `.gcast` files for interactive screen selection. Exported video
has its own storage cost and access policy.
