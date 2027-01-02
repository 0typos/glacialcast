#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Install gcpub and the browser sharing service for the current desktop user.

Run in a trusted checkout or extracted release. No sudo is needed. The
installer never enables, starts or restarts services.
"""

import argparse
import filecmp
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = "glacialcast-share.service"


def publisher() -> Path:
    if not (ROOT / "Cargo.toml").is_file():
        return ROOT / "bin/gcpub"

    subprocess.run([ROOT / "scripts/verify-prerequisites.sh"], cwd=ROOT, check=True)
    build = subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "-p",
            "gcpub",
            "--bin",
            "gcpub",
            "--message-format=json-render-diagnostics",
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )

    # Cargo settings can move the output outside target/release.
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("executable") and artifact["target"]["name"] == "gcpub":
            return Path(artifact["executable"])
    raise RuntimeError("Cargo did not produce a gcpub executable")


def install():
    home = Path.home()
    config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    if not home.is_absolute() or not config.is_absolute():
        raise RuntimeError("HOME and XDG_CONFIG_HOME must be absolute paths")
    binary = home / ".local/bin/gcpub"
    unit = config / "systemd/user" / SERVICE
    template = (ROOT / "deploy" / SERVICE).read_bytes()
    if template.count(b"ExecStart=/usr/local/bin/gcpub share serve\n") != 1:
        raise RuntimeError(f"Unexpected ExecStart in {ROOT / 'deploy' / SERVICE}")
    desired = template.replace(b"/usr/local/bin/gcpub", b"%h/.local/bin/gcpub")
    source = publisher()

    for path in (unit, binary):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RuntimeError(f"Refusing to replace a link or special file at {path}")
    previous = unit.read_bytes() if unit.exists() else None
    if previous is not None:
        # Earlier manual installs used either an absolute path or %h.
        local = previous.replace(os.fsencode(binary), b"%h/.local/bin/gcpub")
        if local not in (desired, desired.replace(b"Type=notify\n", b"Type=simple\n")):
            raise RuntimeError(
                f"Preserved custom unit {unit}. Back up the unit and move local "
                "changes to a systemd drop-in before installing."
            )

    binary.parent.mkdir(parents=True, exist_ok=True)
    unit.parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(dir=binary.parent) as bin_dir,
        tempfile.TemporaryDirectory(dir=unit.parent) as unit_dir,
    ):
        staged = Path(bin_dir) / "gcpub"
        staged_unit = Path(unit_dir) / SERVICE
        shutil.copyfile(source, staged)
        staged.chmod(0o755)
        staged_unit.write_bytes(desired)
        staged_unit.chmod(0o644)

        # Check the host's loader and shared libraries before replacing anything.
        version = subprocess.check_output([staged, "--version"], text=True, timeout=10)
        if not version.startswith("gcpub "):
            raise RuntimeError(f"Expected a gcpub executable at {source}")

        # Rename on each destination filesystem so a running publisher keeps
        # its original executable. Roll back if the unit cannot be installed.
        backup = Path(bin_dir) / "previous"
        update = not os.access(binary, os.X_OK) or not filecmp.cmp(
            binary, staged, shallow=False
        )
        if update:
            if binary.exists() and previous != desired:
                os.link(binary, backup)
            staged.replace(binary)
        try:
            if previous != desired:
                staged_unit.replace(unit)
        except OSError:
            if backup.exists():
                backup.replace(binary)
            elif update:
                binary.unlink()
            raise

    print(f"Installed {version.strip()} at {binary}\nUser service at {unit}")
    print(
        "\nFor a first install, run these commands in your desktop session.\n"
        '  export PATH="$HOME/.local/bin:$PATH"\n'
        "  systemctl --user daemon-reload\n"
        f"  systemctl --user enable --now {SERVICE}\n"
        "  gcpub share status\n"
        "  gcpub share ui\n"
        "\nA running service keeps its previous version. "
        "Restart only after sharing ends."
    )


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        install()
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"Installation failed: {error}")
