#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Exercise the extracted installer in isolation. Packaging CI has Python 3 without uv."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def verify(bundle: Path, home: Path):
    # An archive must work without Cargo or a connection to the login session.
    config = home / "custom config"
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(config),
        "PATH": str(home / "empty"),
    }
    binary = home / ".local/bin/gcpub"
    service = "glacialcast-share.service"
    unit = config / "systemd/user" / service
    source = bundle / "bin/gcpub"
    expected = (
        (bundle / "deploy" / service)
        .read_bytes()
        .replace(b"/usr/local/bin/gcpub", b"%h/.local/bin/gcpub")
    )
    settings = home / ".local/state/glacialcast-share/settings.toml"
    settings.parent.mkdir(parents=True)
    settings.write_bytes(b"keep my settings\n")

    def install(*, reject=None):
        result = subprocess.run(
            [sys.executable, bundle / "scripts/install.py"],
            check=False,
            cwd=home,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if reject is not None:
            assert result.returncode != 0 and str(reject) in result.stderr, result
        else:
            assert result.returncode == 0, result.stderr
            assert "gcpub share ui" in result.stdout

    install()
    assert binary.read_bytes() == source.read_bytes()
    assert os.access(binary, os.X_OK)
    assert unit.read_bytes() == expected
    assert b"ExecStart=%h/.local/bin/gcpub share serve\n" in expected
    assert not (home / ".config").exists()
    assert not (unit.parent / "gcpub.service").exists()

    # A previous manual install used the absolute user path and Type=simple.
    unit.write_bytes(
        expected.replace(b"Type=notify", b"Type=simple").replace(
            b"%h/.local/bin/gcpub", os.fsencode(binary)
        )
    )
    binary.write_bytes(b"previous publisher")
    with binary.open("rb") as old:
        install()
        assert old.read() == b"previous publisher", "overwrote the live executable"
    assert unit.read_bytes() == expected
    assert binary.read_bytes() == source.read_bytes()
    installed = binary.stat()
    install()
    assert os.path.samestat(installed, binary.stat()), "unchanged binary was replaced"
    assert settings.read_bytes() == b"keep my settings\n"

    binary.chmod(0o644)
    install()
    assert os.access(binary, os.X_OK), "reinstall left gcpub non-executable"

    custom = expected + b"\n[Service]\nRestartSec=30\n"
    unit.write_bytes(custom)
    binary.write_bytes(b"preserve this publisher")
    install(reject=unit)
    assert unit.read_bytes() == custom
    assert binary.read_bytes() == b"preserve this publisher"

    unit.unlink()
    unit.symlink_to(settings)
    install(reject=unit)
    assert unit.is_symlink() and settings.read_bytes() == b"keep my settings\n"

    unit.unlink()
    binary.unlink()
    binary.symlink_to(settings)
    install(reject=binary)
    assert not unit.exists() and binary.is_symlink()
    assert settings.read_bytes() == b"keep my settings\n"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="glacialcast install ") as tmp:
        verify(Path(sys.argv[1]).resolve(), Path(tmp))
    print("PASS: archive install, upgrade, repeat install and custom unit protection")
