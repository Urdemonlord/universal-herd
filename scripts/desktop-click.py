#!/usr/bin/env python3
"""Desktop click proof under Xvfb.

Launches the built Tauri app, clicks Start daemon with a
synthetic X11 click, asserts the daemon port opens, clicks
the Services nav, and saves screenshots. Adapted from the
sandbox proof of 12 Dec 2026, without the local sysroot.

Usage: desktop-click.py <app-binary> <output-dir>
Run inside xvfb-run with a session bus (dbus-run-session).
Exit code 0 only when every assertion holds.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

DAEMON_PORT = 47831
# Click points measured on the 1280x820 window from the
# sandbox proof screenshots. Scaled by real window geometry.
START_DAEMON = (1045, 228)
SERVICES_NAV = (85, 270)
BASE_W, BASE_H = 1280, 820


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def shot(out, name):
    path = os.path.join(out, name)
    r = subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab",
         "-video_size", "1440x1000", "-i", os.environ["DISPLAY"],
         "-frames:v", "1", path],
        capture_output=True, text=True)
    if r.returncode != 0 or not os.path.getsize(path):
        raise SystemExit(f"screenshot {name} failed: {r.stderr.strip()}")
    print(f"screenshot {name} ok")
    return path


def window_geometry():
    r = subprocess.run(
        ["xdotool", "search", "--name", "Universal Herd",
         "getwindowgeometry", "--shell", "%@"],
        capture_output=True, text=True)
    geo = {}
    for line in r.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            geo[key] = int(value)
    return geo


def click(geo, point):
    x = geo["X"] + point[0] * geo["WIDTH"] // BASE_W
    y = geo["Y"] + point[1] * geo["HEIGHT"] // BASE_H
    r = subprocess.run(["xdotool", "mousemove", str(x), str(y), "click", "1"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"xdotool click failed: {r.stderr.strip()}")
    print(f"clicked {x},{y}")


def main():
    binary, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    os.makedirs(out, exist_ok=True)
    if port_open(DAEMON_PORT):
        raise SystemExit("daemon port already open before launch")
    tmp = tempfile.mkdtemp(prefix="herd-click-")
    env = dict(
        os.environ,
        HOME=os.path.join(tmp, "home"),
        HERD_CONFIG_DIR=os.path.join(tmp, "config"),
        XDG_RUNTIME_DIR=os.path.join(tmp, "runtime"),
        WEBKIT_DISABLE_DMABUF_RENDERER="1",
        LIBGL_ALWAYS_SOFTWARE="1",
        GDK_BACKEND="x11",
        NO_AT_BRIDGE="1",
    )
    for key in ("HOME", "HERD_CONFIG_DIR", "XDG_RUNTIME_DIR"):
        os.makedirs(env[key], exist_ok=True)
    os.chmod(env["XDG_RUNTIME_DIR"], 0o700)
    log = open(os.path.join(out, "app.log"), "w")
    app = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        geo = {}
        for _ in range(45):
            time.sleep(2)
            if app.poll() is not None:
                raise SystemExit(f"app exited early, see app.log")
            geo = window_geometry()
            if geo.get("WIDTH"):
                break
        if not geo.get("WIDTH"):
            raise SystemExit("app window never appeared")
        print(f"window {geo['WIDTH']}x{geo['HEIGHT']} at {geo['X']},{geo['Y']}")
        time.sleep(5)
        shot(out, "before.png")
        if port_open(DAEMON_PORT):
            raise SystemExit("daemon port open before the click")
        click(geo, START_DAEMON)
        for _ in range(30):
            time.sleep(1)
            if port_open(DAEMON_PORT):
                break
        if not port_open(DAEMON_PORT):
            shot(out, "after.png")
            raise SystemExit("daemon port still closed after Start daemon click")
        print("daemon port open after click")
        time.sleep(3)
        shot(out, "after.png")
        click(geo, SERVICES_NAV)
        time.sleep(3)
        shot(out, "services.png")
        print("desktop click proof passed")
    finally:
        app.terminate()
        try:
            app.wait(timeout=10)
        except subprocess.TimeoutExpired:
            app.kill()


if __name__ == "__main__":
    main()
