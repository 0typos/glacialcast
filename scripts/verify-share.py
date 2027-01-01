#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright"]
# ///
"""Opt-in browser gate on a private Mutter, D-Bus, PipeWire and TLS session.

Never capture the login session or load a personal browser profile. The GTK
and D-Bus fixtures need the distribution's GI bindings, so run them through
uv with the system interpreter outside the Playwright environment.
"""

import argparse
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/release/gcpub"


def fixture():
    """Draw a known color patch, then animate a marker during the cursor test."""
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gdk, GLib, Gtk

    home = Path(os.environ["HOME"])
    assert os.environ["WAYLAND_DISPLAY"] == "wayland-v"
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(home / "rt/bus")

    def draw(widget, ctx, width, height, name):
        ctx.set_source_rgb(0.12, 0.38, 0.54)
        ctx.paint()
        ctx.set_source_rgb(0.9 if (home / "change").exists() else 0.2, 0.4, 0.2)
        ctx.rectangle(0, 0, 180, 180)
        ctx.fill()
        ctx.move_to(220, 150)
        ctx.set_font_size(28)
        ctx.show_text(name)
        if (home / "animate").exists():
            ctx.rectangle(220 + int(time.monotonic() * 20) % 200, 220, 40, 40)
            ctx.fill()
        (home / name).touch()

    def activate(app):
        for monitor in Gdk.Display.get_default().get_monitors():
            window = Gtk.ApplicationWindow(application=app)
            area = Gtk.DrawingArea()
            area.set_draw_func(draw, monitor.get_connector())
            window.set_child(area)
            window.fullscreen_on_monitor(monitor)
            window.present()

            # One final damage event must reach the viewer even when the
            # compositor sends nothing more before the sampling tick.
            def update(widget=area):
                if not (home / "change").exists():
                    return True
                widget.queue_draw()
                return False

            def animate(widget=area):
                if (home / "animate").exists():
                    widget.queue_draw()
                return True

            GLib.timeout_add(20, update)
            GLib.timeout_add(50, animate)

    app = Gtk.Application(application_id="org.glacialcast.Fixture")
    app.connect("activate", activate)
    app.run([])


def move_pointer():
    """Send motion only on the test bus, independent of any desktop session."""
    import math

    import dbus

    home = Path(os.environ["HOME"])
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(home / "rt/bus")
    assert os.environ["XDG_RUNTIME_DIR"] == str(home / "rt")
    bus = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
    name = "org.gnome.Mutter.RemoteDesktop"
    manager = dbus.Interface(
        bus.get_object(name, "/org/gnome/Mutter/RemoteDesktop"), name
    )
    session = dbus.Interface(
        bus.get_object(name, manager.CreateSession()), name + ".Session"
    )
    session.Start()
    start = time.monotonic()
    x = y = 0
    try:
        for i in range(1200):
            dx, dy = round(120 * math.sin(i / 38)), round(85 * math.sin(i / 21))
            session.NotifyPointerMotionRelative(dx - x, dy - y)
            x, y = dx, dy
            time.sleep(max(0, start + (i + 1) / 120 - time.monotonic()))
    finally:
        session.Stop()


def portal_chooser():
    """Give the private XDG portal one selection backed by two real Mutter nodes."""
    import dbus
    import dbus.mainloop.glib
    import dbus.service
    from gi.repository import GLib

    home = Path(os.environ["HOME"])
    assert os.environ["WAYLAND_DISPLAY"] == "wayland-v"
    assert os.environ["XDG_RUNTIME_DIR"] == str(home / "rt")
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(home / "rt/bus")
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
    name = dbus.service.BusName(
        "org.freedesktop.impl.portal.desktop.fixture", bus=bus, do_not_queue=True
    )
    interface = "org.freedesktop.impl.portal.ScreenCast"
    properties = "org.freedesktop.DBus.Properties"

    def mutter(path="/org/gnome/Mutter/ScreenCast", suffix=""):
        service = "org.gnome.Mutter.ScreenCast"
        return dbus.Interface(bus.get_object(service, path), service + suffix)

    class Chooser(dbus.service.Object):
        @dbus.service.method(properties, in_signature="s", out_signature="a{sv}")
        def GetAll(self, iface):
            return {
                "version": dbus.UInt32(4),
                "AvailableSourceTypes": dbus.UInt32(1),
                "AvailableCursorModes": dbus.UInt32(4),
            }

        @dbus.service.method(properties, in_signature="ss", out_signature="v")
        def Get(self, iface, prop):
            return self.GetAll(iface)[prop]

        @dbus.service.method(interface, in_signature="oosa{sv}", out_signature="ua{sv}")
        def CreateSession(self, handle, session, app, options):
            return 0, {"session_id": "fixture"}

        @dbus.service.method(interface, in_signature="oosa{sv}", out_signature="ua{sv}")
        def SelectSources(self, handle, session, app, options):
            assert options["multiple"] and options["cursor_mode"] == 4
            return 0, {}

        @dbus.service.method(
            interface,
            in_signature="oossa{sv}",
            out_signature="ua{sv}",
            async_callbacks=("reply", "error"),
        )
        def Start(self, handle, session, app, window, options, reply, error):
            capture = mutter(mutter().CreateSession({}), ".Session")
            nodes = {}

            def added(index, node):
                size = [(720, 1280), (1280, 720)][index]
                nodes[index] = (node, {"size": dbus.Struct(size, signature="ii")})
                if len(nodes) == 2:
                    streams = dbus.Array([nodes[0], nodes[1]], signature="(ua{sv})")
                    reply(0, {"streams": streams})

            for index in range(2):
                path = capture.RecordMonitor(
                    f"Meta-{index}", {"cursor-mode": dbus.UInt32(2)}
                )
                mutter(path, ".Stream").connect_to_signal(
                    "PipeWireStreamAdded", lambda node, i=index: added(i, node)
                )
            capture.Start()

            def stop():
                if not (home / "end-source").exists():
                    return True
                capture.Stop()
                return False

            GLib.timeout_add(50, stop)

    Chooser(name, "/org/freedesktop/portal/desktop")
    (home / "chooser-ready").touch()
    GLib.MainLoop().run()


def wait(predicate, description):
    until = time.monotonic() + 12
    while time.monotonic() < until:
        if predicate():
            return
        time.sleep(0.04)
    raise TimeoutError(description)


def terminate(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def check_pinch_and_pan(phone, expect):
    """Multi-touch injection uses the Chrome DevTools Protocol."""
    touch = phone.context.new_cdp_session(phone)

    def fingers(action, *coordinates):
        touch.send(
            "Input.dispatchTouchEvent",
            {
                "type": "touch" + action,
                "touchPoints": [
                    {"id": i, "x": x, "y": y} for i, (x, y) in enumerate(coordinates)
                ],
            },
        )

    # A fitted portrait can have space above and below it on a tall phone.
    fitted = phone.locator("#screen").bounding_box()
    fingers("Start", (145, 400), (245, 400))
    fingers("Move", (95, 400), (295, 400))
    fingers("End")
    expect(
        f"Math.abs(screenBox.clientHeight - {2 * fitted['height']}) <= 1 && "
        f"Math.abs(screenBox.clientWidth - {2 * fitted['width']}) <= 1"
    )
    x = phone.locator("#screen").bounding_box()["x"]
    fingers("Start", (185, 400))
    fingers("Move", (240, 400))
    fingers("End")
    expect(f"screenBox.getBoundingClientRect().x > {x + 40}")
    phone.locator("#fit").tap()
    touch.detach()


def run_gate(home, stack, firefox):
    from playwright.sync_api import sync_playwright

    runtime = home / "rt"
    runtime.mkdir(mode=0o700)
    bus = runtime / "bus"
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_DATA_HOME": str(home / "data"),
        "XDG_CACHE_HOME": str(home / "cache"),
        "XDG_SESSION_TYPE": "wayland",
        "GSETTINGS_BACKEND": "memory",
        "WAYLAND_DISPLAY": "wayland-v",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(bus),
        "PIPEWIRE_RUNTIME_DIR": str(runtime),
        "XDG_CURRENT_DESKTOP": "GNOME",
        "LIBGL_ALWAYS_SOFTWARE": "1",
        "GDK_BACKEND": "wayland",
        "GSK_RENDERER": "cairo",
        "TOKIO_WORKER_THREADS": "2",
    }
    assert env["DBUS_SESSION_BUS_ADDRESS"] != os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    assert env["XDG_RUNTIME_DIR"] != os.environ.get("XDG_RUNTIME_DIR")

    def spawn(*args, **extra_env):
        process = subprocess.Popen(args, env=env | extra_env, stdout=subprocess.DEVNULL)
        stack.callback(terminate, process)
        return process

    def command(*args):
        return subprocess.check_output(args, env=env, text=True, timeout=15)

    def cli(*args):
        return command(BINARY, "share", *args)

    def names():
        return command(
            "busctl",
            "--address=" + env["DBUS_SESSION_BUS_ADDRESS"],
            "list",
            "--acquired",
            "--no-legend",
        )

    config = home / "bus.conf"
    config.write_text(
        '<busconfig><type>session</type><auth>EXTERNAL</auth><policy context="default">'
        '<allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>'
    )
    spawn(
        "systemd-socket-activate",
        "--now",
        "-E",
        "XDG_RUNTIME_DIR",
        "-E",
        "DBUS_SESSION_BUS_ADDRESS",
        "-E",
        "HOME",
        "--listen=" + str(bus),
        "--",
        "dbus-broker-launch",
        "--scope",
        "user",
        "--config-file",
        config,
    )
    wait(lambda: bus.exists() and "org.freedesktop.DBus" in names(), "test bus")
    spawn("pipewire")
    wait(lambda: (runtime / "pipewire-0").exists(), "PipeWire")
    spawn("wireplumber", "--profile=policy")
    spawn(
        "mutter",
        "--wayland",
        "--no-x11",
        "--headless",
        "--virtual-monitor=720x1280@60",
        "--virtual-monitor=1280x720@60",
        "--virtual-monitor=720x1280@60",
        "--wayland-display=wayland-v",
    )
    wait(
        lambda: (
            (runtime / "wayland-v").exists()
            and "org.gnome.Mutter.ScreenCast" in names()
        ),
        "virtual compositor",
    )
    fixture_cmd = [
        shutil.which("uv"),
        "run",
        "--offline",
        "--no-project",
        "--python",
        "/usr/bin/python3",
        "python",
        Path(__file__).resolve(),
    ]
    spawn(*fixture_cmd, "fixture")
    wait(lambda: all((home / f"Meta-{i}").exists() for i in range(3)), "GTK fixtures")
    # The private Mutter test server implements the same API as Niri.
    # Feed focus events through a separate, deterministic IPC socket.
    focus = stack.enter_context(socket.socket(socket.AF_UNIX))
    focus.settimeout(5)
    focus.bind(str(runtime / "focus"))
    focus.listen(1)
    env.update(XDG_CURRENT_DESKTOP="niri", NIRI_SOCKET=str(runtime / "focus"))

    # A failed notification must not leave behind a stale control endpoint.
    control = runtime / "glacialcast-share/control.json"
    start = (BINARY, "share", "serve", "--port", "0")
    failed = subprocess.run(
        start,
        env=env | {"NOTIFY_SOCKET": str(runtime / "missing")},
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert failed.returncode and b"notifying systemd" in failed.stderr
    assert not control.exists()

    # Type=notify must guarantee an immediate status call works. The restart
    # below also exercises a foreground run outside systemd.
    ready = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
    ready.settimeout(5)
    ready.bind(str(runtime / "notify"))
    service = spawn(*start, NOTIFY_SOCKET=ready.getsockname())
    assert ready.recv(64) == b"READY=1"
    admin = json.loads(control.read_text())
    status = cli("status")
    assert status.startswith("Idle")
    backend = re.search(r"127\.0\.0\.1:\d+", status)[0]
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    origin = f"https://localhost:{port}"
    caddy = home / "Caddyfile"
    caddy.write_text(
        "{\n admin off\n skip_install_trust\n auto_https disable_redirects\n}\n"
        + origin
        + " {\n bind 127.0.0.1\n tls internal\n reverse_proxy "
        + backend
        + "\n}\n"
    )
    spawn("caddy", "run", "--config", caddy)
    root = home / "data/caddy/pki/authorities/local/root.crt"
    wait(root.is_file, "ephemeral certificate")
    profiles = (
        [home / "firefox"]
        if firefox
        else [home / ".pki/nssdb", home / "data/pki/nssdb"]
    )
    for nss in profiles:
        nss.mkdir(mode=0o700, parents=True)
        command("certutil", "-d", "sql:" + str(nss), "-N", "--empty-password")
        command(
            "certutil",
            "-d",
            "sql:" + str(nss),
            "-A",
            "-t",
            "C,,",
            "-n",
            "test",
            "-i",
            root,
        )

    p = stack.enter_context(sync_playwright())
    if firefox:
        profile = p.firefox.launch_persistent_context(
            profiles[0], headless=True, env=env
        )
        stack.callback(profile.close)
        browser = profile.browser
    else:
        browser = p.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
            chromium_sandbox=True,
            env=env,
            args=[
                "--disable-background-networking",
                "--disable-sync",
                "--no-first-run",
            ],
        )
        stack.callback(browser.close)
    print(browser.browser_type.name, browser.version, flush=True)
    errors = []

    def new_page(**options):
        page = browser.new_page(**options)
        page.set_default_timeout(6000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        return page

    def check_icons(page):
        icons = page.evaluate("""async () => {
            const links = document.querySelectorAll('link[rel=icon],link[rel=apple-touch-icon]');
            const icons = Promise.all([...links].map(async link => {
                const image = new Image();
                image.src = link.href;
                await image.decode();
                return [link.rel, link.type, image.naturalWidth, image.naturalHeight];
            }));
            let timer;
            const deadline = new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('Icon decode timed out')), 5000);
            });
            return Promise.race([icons, deadline]).finally(() => clearTimeout(timer));
        }""")
        assert ["icon", "image/svg+xml", 64, 64] in icons, icons
        assert ["icon", "image/x-icon", 48, 48] in icons, icons
        assert ["apple-touch-icon", "", 180, 180] in icons, icons

    guest = new_page()
    guest.goto(origin)
    guest.get_by_text("Invitation required").wait_for()
    assert guest.locator("#screen").is_hidden()
    guest.close()

    desktop = new_page()
    desktop.goto(f"http://127.0.0.1:{admin['port']}/#{admin['secret']}")
    check_icons(desktop)
    desktop.locator("#origin").fill(origin)
    assert desktop.locator("#ram").is_checked()
    assert desktop.locator("#diskSize").is_disabled()
    desktop.locator("#disk").check()
    desktop.locator("#diskSize").fill("0.5")
    desktop.locator("#diskUnit").select_option("1")
    assert desktop.locator("#diskSize").input_value() == "512"
    desktop.locator("#diskSize").fill("0")
    assert not desktop.locator("#settings").evaluate("form => form.checkValidity()")
    desktop.locator("#diskSize").fill("16")
    desktop.locator("#edge").fill("1920")
    desktop.locator("#quality").fill("90")
    desktop.locator("#save").click()
    desktop.get_by_text("Settings saved.").wait_for()
    saved = cli("status")
    assert "Temporary disk  |  16 MiB max" in saved
    assert "1920 px max edge  |  JPEG quality 90" in saved

    # A second controller starting the saved share must replace a stale draft.
    other = new_page()
    other.goto(f"http://127.0.0.1:{admin['port']}/#{admin['secret']}")
    other.locator("#diskOptions").wait_for()
    other.locator("#ram").check()
    desktop.locator("#toggle").click()
    desktop.locator("#copy").wait_for()
    other.locator("#copy").wait_for()
    assert other.locator("#disk").is_checked()
    assert other.locator("#diskSize").input_value() == "16"
    other.close()
    assert desktop.locator("#diskSize").is_disabled()
    assert desktop.locator("#disk").evaluate("r => getComputedStyle(r).opacity === '0'")
    assert desktop.locator("#medium").inner_text() == "Disk"
    link = cli("status").splitlines()
    link = next(line for line in link if line.startswith(origin + "/#"))
    ipc = stack.enter_context(focus.accept()[0])
    ipc.settimeout(3)
    assert ipc.recv(100) == b'"EventStream"\n'
    workspaces = [
        {"id": i, "output": f"Meta-{i}", "is_focused": i == 1} for i in range(3)
    ]
    ipc.sendall(
        json.dumps({"WorkspacesChanged": {"workspaces": workspaces}}).encode() + b"\n"
    )
    phone = new_page(
        viewport={"width": 393, "height": 852}, is_mobile=not firefox, has_touch=True
    )
    frames = []

    def count_frames(request):
        if request.url.startswith(origin + "/frame/"):
            frames.append(request.url)

    phone.on("request", count_frames)
    phone.goto(link)
    check_icons(phone)
    phone.locator("#code").wait_for()
    assert phone.url == origin + "/"
    code = phone.locator("#code").inner_text()
    desktop.get_by_text("Request " + code, exact=True).wait_for()
    desktop.get_by_role("button", name="Approve", exact=True).click()
    phone.locator("#screen").wait_for()

    def expect(expression):
        wait(lambda: phone.evaluate(expression), expression)

    def patch(red):
        expect(
            'picture.width>0 && Math.abs(picture.getContext("2d").getImageData(80,80,1,1).data[0]-'
            + str(red)
            + ")<10"
        )

    expect("picture.width===1280")
    patch(51)
    ipc.sendall(b'{"WorkspaceActivated":{"id":2,"focused":true}}\n')
    expect("picture.height===1280")
    patch(51)
    phone.locator("#zoomIn").tap()
    expect("screenBox.clientHeight > stage.clientHeight")
    phone.locator("#fit").tap()
    expect("screenBox.clientHeight <= stage.clientHeight")

    if not firefox:
        check_pinch_and_pan(phone, expect)

    # Both rows stay compact, with the full bar height available for touch.
    for width, height in [(320, 568), (568, 320), (393, 852)]:
        phone.set_viewport_size({"width": width, "height": height})
        expect(
            "stage.clientHeight < innerHeight && document.body.scrollWidth <= innerWidth"
        )
        assert phone.evaluate("""() => {
            const bars = document.querySelectorAll('.bar');
            return [...bars].every(bar => bar.clientHeight <= 40 && bar.scrollWidth <= bar.clientWidth)
                && el('screens').scrollWidth <= el('screens').clientWidth
                && slider.clientWidth >= 80
                && [slider, el('pause'), el('follow'), el('expand')].every(e => e.clientHeight >= 32);
        }"""), (width, height)
        phone.locator("#viewport").tap()
        expect("stage.clientHeight === innerHeight")
        assert phone.locator("header").is_hidden()
        assert phone.locator("#playback").is_hidden()
        phone.locator("#viewport").tap()
        expect("stage.clientHeight < innerHeight")
        assert phone.locator("header").is_visible()
        assert phone.locator("#playback").is_visible()

    # A long output name must fit between sticky Follow and the zoom controls.
    assert phone.locator("#screens button:last-child").evaluate("""button => {
        const label = button.querySelector('span'), name = label.textContent;
        label.textContent = 'DisplayPort-1-Extended-Presentation-Monitor';
        button.scrollIntoView({inline:'nearest'});
        const rect = label.getBoundingClientRect();
        label.textContent = name;
        return rect.left >= el('follow').getBoundingClientRect().right &&
            rect.right <= el('tools').getBoundingClientRect().left;
    }""")
    phone.get_by_role("button", name="Meta-0").click()
    ipc.sendall(b'{"WorkspaceActivated":{"id":1,"focused":true}}\n')
    expect("document.querySelector('nav .active')?.textContent==='Meta-1'")
    assert phone.evaluate("picture.height===1280")
    phone.get_by_role("button", name="Follow", exact=True).click()
    expect("picture.width===1280")
    fetched = len(frames)
    phone.locator("#pause").click()
    phone.get_by_role("button", name="Play", exact=True).wait_for()
    (home / "change").touch()
    wait(
        lambda: desktop.locator("#usage").evaluate(
            "m => m.max === 16777216 && m.value > 0"
        ),
        "changed pictures reached the bounded playback file",
    )

    def playback_files():
        files = []
        directory = home / "state/glacialcast-share"
        for fd in Path(f"/proc/{service.pid}/fd").iterdir():
            with contextlib.suppress(FileNotFoundError):
                if Path(os.readlink(fd)).parent == directory:
                    info = fd.stat()
                    if info.st_nlink == 0:
                        files.append(info.st_size)
        return files

    assert fetched > 0 and len(frames) == fetched, "pausing reloaded the same picture"
    sizes = playback_files()
    assert len(sizes) == 1 and 0 < sizes[0] <= 16 * 1024**2, sizes
    patch(51)
    phone.locator("#live").click()
    patch(230)
    phone.locator("#back").click()
    patch(51)
    phone.locator("#live").click()
    patch(230)

    # A newly admitted viewer can rewind before joining without moving the
    # first viewer's playhead.
    late = new_page()
    late.goto(link)
    late.locator("#code").wait_for()
    cli("approve", late.locator("#code").inner_text())
    late.locator("#screen").wait_for()
    assert late.evaluate("innerHeight - stage.clientHeight <= 64")
    late.keyboard.press("1")
    wait(lambda: late.evaluate("pin===0 && picture.height===1280"), "keyboard pin")
    late.keyboard.press("0")
    wait(lambda: late.evaluate("pin===null && picture.width===1280"), "keyboard follow")

    # Previewing a delay must not move the timeline underneath the pointer.
    seek = late.locator("#seek")
    track = seek.bounding_box()
    y = track["y"] + track["height"] / 2
    late.mouse.move(track["x"] + track["width"] - 4, y)
    late.mouse.down()
    late.mouse.move(track["x"] + track["width"] / 2, y)
    late.locator("#preview").wait_for()
    assert seek.bounding_box() == track
    late.mouse.up()
    wait(lambda: late.evaluate("!state.live"), "drag from live")
    late.keyboard.press("l")
    wait(lambda: late.evaluate("state.live"), "live after dragging")
    late.keyboard.press("Space")
    late.get_by_role("button", name="Play", exact=True).wait_for()
    seek.press("Home")
    wait(
        lambda: late.evaluate(
            'state.position===0 && picture.width && picture.getContext("2d").getImageData(80,80,1,1).data[0]<70'
        ),
        "new viewer rewound to the initial picture",
    )
    assert phone.evaluate("state.live")
    patch(230)
    late.keyboard.press("l")
    wait(lambda: late.evaluate("state.live && picture.width===1280"), "keyboard live")
    late.close()
    spawn(*fixture_cmd, "motion")
    expect("state.screens.some(s=>s.pointer)")
    moving = phone.evaluate("state.screens.find(s=>s.pointer).name")
    phone.get_by_role("button", name=moving).click()
    phone.locator("#pointer").wait_for()
    expect("displayed === state.screens[selected].revision")

    # Supply damage at 20 Hz. Only the selected screen's decoded pictures count.
    (home / "animate").touch()
    measured, pictures = phone.evaluate("""()=>new Promise(resolve=>{
        const p=document.getElementById('pointer'),start=performance.now();
        let last,changes=0,revision=displayed,pictures=0;
        function frame(now){
            if(!p.hidden && p.style.transform!==last){changes++;last=p.style.transform}
            if(displayed!==revision){pictures++;revision=displayed}
            if(now-start>=3000)resolve([changes*1000/(now-start),pictures]);
            else requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
    })""")
    assert measured > 39, measured
    # The measurement window can start or end mid-decode.
    assert 2 <= pictures <= 4, pictures
    phone.locator("#pause").tap()
    expect("state.paused && !cursor.hidden")
    phone.locator("#zoomIn").tap()
    expect("""(() => {
        const [x,y,w,h] = state.screens[selected].pointer, shape = shapes[selected];
        const p = cursor.getBoundingClientRect(), s = picture.getBoundingClientRect();
        return Math.abs(p.x + (shape?.x ?? 2)*p.width/cursor.width - (s.x + x*s.width/w)) < 1 &&
               Math.abs(p.y + (shape?.y ?? 2)*p.height/cursor.height - (s.y + y*s.height/h)) < 1;
    })()""")
    cli("revoke", code)
    phone.get_by_text("Viewing ended").wait_for()
    assert phone.evaluate("picture.width===0")
    assert cli("stop").startswith("Idle")
    desktop.locator("#stats").wait_for(state="hidden")
    wait(lambda: not playback_files(), "stopping closed the temporary playback file")
    print(
        f"PASS: approval, focus, pin, rewind, revoke, {measured:.1f} cursor changes/s, "
        f"{pictures} pictures in 3 s at 1 picture/s"
    )

    # Exercise the portal FD path with the real broker. Only the chooser is
    # scripted. Reuse the saved origin and restart idle on the same backend.
    desktop.close()
    terminate(service)
    assert not control.exists()
    del env["NIRI_SOCKET"]
    portals = home / "portals"
    portals.mkdir()
    env.update(XDG_CURRENT_DESKTOP="fixture", XDG_DESKTOP_PORTAL_DIR=str(portals))
    (portals / "fixture.portal").write_text(
        "[portal]\nDBusName=org.freedesktop.impl.portal.desktop.fixture\n"
        "Interfaces=org.freedesktop.impl.portal.ScreenCast;\nUseIn=fixture\n"
    )
    config = home / "config/xdg-desktop-portal"
    config.mkdir(parents=True, exist_ok=True)
    (config / "portals.conf").write_text("[preferred]\ndefault=fixture\n")
    spawn(*fixture_cmd, "chooser")
    wait((home / "chooser-ready").exists, "test chooser")
    spawn("/usr/libexec/xdg-permission-store")
    wait(lambda: "org.freedesktop.impl.portal.PermissionStore" in names(), "store")
    spawn("/usr/libexec/xdg-desktop-portal")
    wait(lambda: "org.freedesktop.portal.Desktop" in names(), "desktop portal")
    spawn(BINARY, "share", "serve", "--port", backend.split(":")[1])
    wait(control.exists, "restarted service")
    restarted = cli("status")
    assert restarted.startswith("Idle") and "Temporary disk  |  16 MiB max" in restarted
    assert "Memory only" in cli(
        "set", "--portal", "--playback-disk-mib", "0", "--max-edge", "960"
    )

    # The new invitation changes only the fragment of the current tab.
    phone.goto(
        next(s for s in cli("start").splitlines() if s.startswith(origin + "/#"))
    )
    phone.locator("#code").wait_for()
    assert phone.url == origin + "/"
    cli("approve", phone.locator("#code").inner_text())
    expect("picture.height===960 && picture.width===540")
    patch(230)
    phone.get_by_role("button", name="Screen 2").click()
    expect("picture.width===960 && picture.height===540")
    patch(230)
    (home / "end-source").touch()
    phone.get_by_text("Viewing ended").wait_for()
    assert phone.evaluate("picture.width===0")
    assert cli("status").startswith("Idle")
    phone.get_by_role("button", name="Reconnect").click()
    phone.get_by_text("Unable to join").wait_for()
    assert not errors, errors
    print("PASS: idle restart, two portal screens, source removal ends access")


if __name__ == "__main__":
    if sys.argv[1:] == ["fixture"]:
        fixture()
    elif sys.argv[1:] == ["motion"]:
        move_pointer()
    elif sys.argv[1:] == ["chooser"]:
        portal_chooser()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument(
            "--firefox",
            action="store_true",
            help="run in Playwright Firefox without the Chrome-only pinch and pan test",
        )
        args = parser.parse_args()
        with (
            tempfile.TemporaryDirectory() as directory,
            contextlib.ExitStack() as stack,
        ):
            run_gate(Path(directory), stack, args.firefox)
