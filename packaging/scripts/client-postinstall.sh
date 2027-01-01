#!/bin/sh
# Only the desktop user chooses when to enable sharing.
set -e

if [ "$1" = "1" ] || { [ "$1" = "configure" ] && [ -z "$2" ]; }; then
    cat <<'NOTE'
GlacialCast is installed. Set up a private HTTPS proxy to 127.0.0.1:8897
using /usr/share/doc/gcpub/docs/internet-deployment.md.

From your Wayland desktop, start the idle browser sharing service.

  systemctl --user daemon-reload
  systemctl --user enable --now glacialcast-share.service
  gcpub share status
  gcpub share ui

Select screens and choose Start sharing to create an invitation.
CLI and playback settings are in /usr/share/doc/gcpub/README.md.
For native relay streaming see /usr/share/doc/gcpub/docs/native-streaming.md.
NOTE
fi
