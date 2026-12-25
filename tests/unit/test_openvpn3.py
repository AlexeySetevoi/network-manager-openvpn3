# SPDX-License-Identifier: GPL-2.0-or-later
import pytest
from gi.repository import Gio, GLib

from nm_openvpn3 import openvpn3 as ov3


def test_netcfg_manages_dns(tmp_path):
    f = tmp_path / "netcfg.json"
    assert not ov3.netcfg_manages_dns(str(f))
    f.write_text('{\n\t//  Option --systemd-resolved :: Systemd-resolved in use\n\t"systemd_resolved" : true\n}\n')
    assert ov3.netcfg_manages_dns(str(f))
    for content in (b"{}\n", b"", b"{broken", b"[1]", b"\xff"):
        f.write_bytes(content)
        assert not ov3.netcfg_manages_dns(str(f))
    assert not ov3.netcfg_manages_dns(str(tmp_path))  # unreadable


class StartingBus:
    """Its objects appear after a few calls, or never."""

    def __init__(self, failures):
        self.failures = failures
        self.calls = 0

    def call_sync(self, *args):
        self.calls += 1
        if self.calls <= self.failures:
            raise Gio.DBusError.new_for_dbus_error("org.freedesktop.DBus.Error.UnknownMethod",
                                                   "Object does not exist at path")
        return GLib.Variant("(o)", ("/net/openvpn/v3/x",))


@pytest.fixture(autouse=True)
def sleeps(monkeypatch):
    calls = []
    monkeypatch.setattr(ov3.time, "sleep", calls.append)
    return calls


def test_waits_for_a_starting_service_and_a_new_session():
    assert ov3.Client(StartingBus(2)).import_config("n", "t") == "/net/openvpn/v3/x"
    session = ov3.Client(StartingBus(2)).new_tunnel("/cfg")
    session.client.bus = StartingBus(2)
    session.log_forward(True)
    assert session.client.bus.calls == 3


def test_does_not_wait_for_an_object_that_is_gone(sleeps):
    client = ov3.Client(StartingBus(99))
    session = ov3.Session(client, "/net/openvpn/v3/sessions/gone")
    for call in (session.disconnect, session.ready, session.pending_inputs,
                 lambda: session.prop("status"), lambda: client.remove_config("/cfg")):
        with pytest.raises(GLib.Error, match="does not exist"):
            call()
    assert client.bus.calls == 5 and sleeps == []
