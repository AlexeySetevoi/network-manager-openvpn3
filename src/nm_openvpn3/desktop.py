# SPDX-License-Identifier: GPL-2.0-or-later
"""Reaching the user sitting at the desktop from the root service.

Web based VPN logins need a browser. The service runs as root outside any
user session, so it asks logind for the active graphical session and runs
open_url.py through that user's systemd manager, which carries the session's
display environment. The browser is started by xdg-desktop-portal: a
browser spawned directly (xdg-open) would live in the transient unit and be
killed with it.
"""

import os

from gi.repository import Gio, GLib

LOGIND = "org.freedesktop.login1"
SESSION_IF = "org.freedesktop.login1.Session"
PROPS = "org.freedesktop.DBus.Properties"

LAUNCH_TIMEOUT_S = 30


class NoDesktopUser(Exception):
    pass


def _get(bus, path, iface, prop):
    (value,) = bus.call_sync(LOGIND, path, PROPS, "Get", GLib.Variant("(ss)", (iface, prop)),
                             GLib.VariantType("(v)"), Gio.DBusCallFlags.NONE, 5000, None).unpack()
    return value


def active_user(users=None, bus=None):
    """User name of the active session on seat0, or raise NoDesktopUser.

    @users are the only ones to accept, None: anybody.
    """
    try:
        bus = bus or Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        session_id, session_path = _get(bus, "/org/freedesktop/login1/seat/seat0",
                                        "org.freedesktop.login1.Seat", "ActiveSession")
        if not session_id or session_path == "/":
            raise NoDesktopUser("no active desktop session")
        if _get(bus, session_path, SESSION_IF, "Class") != "user":
            raise NoDesktopUser("nobody is logged in at the desktop")
        if _get(bus, session_path, SESSION_IF, "Type") not in ("wayland", "x11"):
            raise NoDesktopUser("the active session is not graphical")
        name = _get(bus, session_path, SESSION_IF, "Name")
    except GLib.Error as e:
        raise NoDesktopUser(f"cannot find the desktop session: {e.message}") from e
    if users is not None and name not in users:
        raise NoDesktopUser(f"the connection is not available to {name}, who is at the desktop")
    return name


def command(user):
    # The URL goes to stdin: it is a secret, and systemd-run expands ${VAR} in arguments.
    return ["systemd-run", f"--machine={user}@.host", "--user", "--collect", "--quiet", "--wait", "--pipe",
            "--description=OpenVPN 3 login page", "--",
            "/usr/bin/python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "open_url.py")]


def open_url(url, users, done):
    """Starts opening url in the desktop user's default browser; returns the user name.

    @done is called later with whether it worked.
    """
    user = active_user(users)
    proc = Gio.Subprocess.new(command(user), Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_SILENCE)
    timer = GLib.timeout_source_new_seconds(LAUNCH_TIMEOUT_S)
    timer.set_callback(lambda *_args: proc.force_exit())  # PyGObject 3.56 passes none
    timer.attach(None)

    def finished(_proc, result):
        timer.destroy()
        try:
            proc.communicate_utf8_finish(result)
        except GLib.Error:
            # It exited without reading the URL.
            done(False)
            return
        done(proc.get_successful())

    proc.communicate_utf8_async(url, None, finished)
    return user
