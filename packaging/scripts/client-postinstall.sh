#!/bin/sh
# Nothing is enabled here either. The publisher captures a logged-in graphical
# session, so it is a user unit: there is no system-wide "on", and only the
# person at the session can decide to start it.
set -e

if [ "$1" = "1" ] || { [ "$1" = "configure" ] && [ -z "$2" ]; }; then
    cat <<'NOTE'
gcpub is installed and not running.

For direct LAN or VPN sharing, configure a local HTTPS reverse proxy to
127.0.0.1:8897. Run these commands as the desktop user.

  systemctl --user enable --now glacialcast-share.service
  gcpub share ui

The service starts idle. See /usr/share/doc/gcpub/share.toml.example.

For native relay publishing, run these steps as the desktop user.

  1. mkdir -p ~/.config/glacialcast && cp \
       /usr/share/doc/gcpub/client.toml.example \
       ~/.config/glacialcast/client.toml
     chmod 600 ~/.config/glacialcast/client.toml
     Optionally set ingest_server_key to the relay key printed by gcrelay;
     without it, the publisher uses trust on first use and pins that key.
  2. systemctl --user enable --now gcpub

Give a viewer access by exchanging device keys, from the viewer's machine:
  gcview --trust "$(ssh THIS_HOST gcpub allow "$(gcview --identity)")"
then view with `gcview HOST:8899`.
NOTE
fi
