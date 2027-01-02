# Support matrix

## Direct browser sharing

`gcpub share` publishes from Linux Wayland. Invited viewers need a current
browser, a route to the private HTTPS site and trust in its certificate.
The browser draws JPEGs and a separate pointer on a canvas. It needs no
extension, native viewer or H.264 decoder.

| Environment | Tested behavior | Limits |
| --- | --- | --- |
| Firefox and Chrome on Linux | Setup, approval, screen switching, zoom, rewind to before joining, return to live and revocation | Tested on native Wayland and on X11 through XWayland. The [repeatable browser check](testing-demo-guide.md#direct-browser-sharing) runs headless. |
| WebKitGTK on Wayland | Invitation, approval, Follow, pin, pause, rewind, return to live and revocation | Linux smoke test only. Safari and iOS need separate testing. |
| Phone-sized viewports | Touch controls in portrait and landscape down to 320 px in Firefox and Chrome. Pinch and pan in Chrome. | Emulation only. Physical Android and iOS browsers need validation. |
| [Recording playback](recordings.md) | Standalone HTML with local files, private HTTPS replay, following a growing folder, gaps and late files | Chrome and Firefox on Linux. Offline playback also tested in graphical Wayland and XWayland sessions with a 30-minute synthetic timeline. |
| Video export | Silent H.264 MP4 clips and static MPEG-DASH from completed recordings | Optional FFmpeg with libx264 or libopenh264. The [video check](testing-demo-guide.md#recording-and-video-checks) decodes both with ffprobe. |
| Wayland capture | Mutter virtual monitors, PipeWire, scripted Niri focus changes and a test portal chooser | Actual compositor, driver and portal combinations need validation. Automatic **Follow** requires Niri. |

The service is experimental. X11 is supported for viewing only. Other
Wayland desktops need an XDG ScreenCast portal that supplies separate
cursor metadata. A viewer can pin any selected screen.

## Native encrypted streaming

| Component | Implemented | Release evidence |
| --- | --- | --- |
| Publisher capture | XDG Portal/PipeWire on Wayland; deterministic test source | Synthetic CI; compositor-specific validation required |
| Publisher encoding | OpenH264 H.264 Annex-B | Synthetic E2E validated |
| Viewer window | egui/winit on Wayland and X11 | Builds on Linux; target-session validation required |
| Viewer layouts | 1, 2, 4, 6 tiles; tile fullscreen; keyboard switching | Unit/build evidence; four-stream performance host gate pending |
| Retained playback | Oldest, timestamp slider, explicit live edge | Protocol E2E validated |
| Relay | Linux native TCP, SQLite durable opaque history | Crash/retention/unit and process E2E validated |
| Local browser gateway | Live video and cursor for trusted publishers' streams through `gcview --serve` on loopback, without rewind | Experimental. Headless Chrome on the development host only. |
| Offline viewer | Not supported | Removed before protocol v9 |

Wayland is the primary viewer and capture target. X11 is a viewer target only;
publishing uses the Wayland portal/PipeWire capture path. A platform becomes
release-supported only after expected pixels and interaction are observed in
that actual graphical session. Until then it is experimental, even if CI builds.

The protocol has no stream-count limit. The UI is optimized and acceptance
tested for up to four simultaneous decoders; six tiles are available as a
convenience layout. About twenty concurrent viewers per publisher is the design
envelope for per-viewer HPKE key delivery, not a hard protocol maximum.
