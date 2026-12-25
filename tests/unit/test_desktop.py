# SPDX-License-Identifier: GPL-2.0-or-later
"""Finding the desktop user and opening the login page as them."""

import os
import subprocess
import sys

import pytest
from gi.repository import Gio, GLib

from nm_openvpn3 import desktop

URL = "https://vpn.example.net/start?state=a'b\"&h=${HOME}&x=1"


class Logind:
    def __init__(self, **session):
        self.session = {"Class": "user", "Type": "wayland", "Name": "alice", **session}

    def call_sync(self, _svc, path, _iface, _method, args, *_rest):
        prop = args.unpack()[1]
        if prop == "ActiveSession":
            value = self.session.get("active", ("2", "/org/freedesktop/login1/session/_32"))
            if value is None:
                raise Gio.DBusError.new_for_dbus_error("org.freedesktop.DBus.Error.UnknownObject", "No seat0")
            return GLib.Variant("(v)", (GLib.Variant("(so)", value),))
        return GLib.Variant("(v)", (GLib.Variant("s", self.session[prop]),))


def test_active_user():
    assert desktop.active_user(None, Logind()) == "alice"
    assert desktop.active_user({"alice", "bob"}, Logind()) == "alice"


@pytest.mark.parametrize("users, session", [
    (None, {"Class": "greeter"}),
    (None, {"Type": "tty"}),
    (None, {"active": ("", "/")}),
    (None, {"active": None}),
    ({"bob"}, {}),
    (set(), {}),
])
def test_no_desktop_user(users, session):
    with pytest.raises(desktop.NoDesktopUser):
        desktop.active_user(users, Logind(**session))


def launch(monkeypatch, argv, timeout=5):
    monkeypatch.setattr(desktop, "active_user", lambda users: "alice")
    monkeypatch.setattr(desktop, "command", lambda user: argv)
    monkeypatch.setattr(desktop, "LAUNCH_TIMEOUT_S", timeout)
    results = []
    assert desktop.open_url(URL, None, results.append) == "alice"
    assert results == []
    ctx = GLib.MainContext.default()
    while not results:
        ctx.iteration(True)
    return results


def test_url_arrives_on_stdin(monkeypatch, tmp_path):
    out = tmp_path / "url"
    assert launch(monkeypatch, ["sh", "-c", f"cat > {out}"]) == [True]
    assert out.read_text() == URL


def test_launch_failures(monkeypatch):
    assert launch(monkeypatch, ["false"]) == [False]
    assert launch(monkeypatch, ["sleep", "60"], timeout=1) == [False]


def test_command_runs_the_helper_as_the_user():
    cmd = desktop.command("alice")
    assert "--machine=alice@.host" in cmd
    assert cmd[-3:-1] == ["/usr/bin/python3", "-I"] and os.path.exists(cmd[-1])


PORTAL = """
<node><interface name="org.freedesktop.portal.OpenURI">
  <method name="OpenURI">
    <arg name="parent_window" type="s" direction="in"/><arg name="uri" type="s" direction="in"/>
    <arg name="options" type="a{sv}" direction="in"/><arg name="handle" type="o" direction="out"/>
  </method>
</interface></node>
"""


@pytest.fixture
def portal():
    """A desktop portal on a private session bus; yields (address, opened URLs)."""
    bus = Gio.TestDBus.new(Gio.TestDBusFlags.NONE)
    bus.up()
    con = Gio.DBusConnection.new_for_address_sync(
        bus.get_bus_address(),
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION)
    opened = []

    def on_call(_c, _s, _p, _i, _m, params, invocation):
        opened.append(params.unpack()[1])
        invocation.return_value(GLib.Variant("(o)", ("/request",)))

    con.register_object("/org/freedesktop/portal/desktop",
                        Gio.DBusNodeInfo.new_for_xml(PORTAL).interfaces[0], on_call, None, None)
    Gio.bus_own_name_on_connection(con, "org.freedesktop.portal.Desktop", Gio.BusNameOwnerFlags.NONE, None, None)
    yield bus.get_bus_address(), opened
    con.close_sync(None)
    bus.down()


def run_helper(address, url):
    helper = desktop.command("alice")[-1]
    proc = subprocess.Popen([sys.executable, "-I", helper], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": address})
    proc.stdin.write(url)
    proc.stdin.close()
    ctx = GLib.MainContext.default()
    while proc.poll() is None:
        ctx.iteration(False)
    return proc.returncode, proc.stderr.read()


def test_helper_opens_the_url_unchanged(portal):
    address, opened = portal
    assert run_helper(address, URL) == (0, "")
    assert opened == [URL]


def test_helper_refuses_other_schemes(portal):
    address, opened = portal
    code, _ = run_helper(address, "file:///etc/shadow")
    assert code != 0 and opened == []


def test_helper_does_not_print_the_url(portal):
    address, _ = portal
    code, err = run_helper("unix:path=/nonexistent", URL)
    assert code != 0 and err and "vpn.example.net" not in err
