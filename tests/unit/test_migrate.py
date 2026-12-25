# SPDX-License-Identifier: GPL-2.0-or-later
import os

import conncheck
import nmjson
import pytest
from gi.repository import GLib
from nm_openvpn3 import connection as fmt
from nm_openvpn3 import migrate

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "fixtures", "connections")


def fixture(name):
    return nmjson.read(os.path.join(FIXTURES, f"{name}.json"))


def test_legacy_connection_is_moved_with_its_secrets():
    con = fixture("legacy-userpass")
    profile = fmt.setting_profile(con.get_setting_vpn())
    con.get_setting_vpn().remove_secret("password")
    saved = []

    def fetch(c):
        # Stands for NetworkManager handing out the stored secrets.
        c.get_setting_vpn().add_secret("password", "s3cret")

    moved, failed = migrate.migrate([con, fixture("system-cert")], fetch, saved.append)
    assert moved == ["legacy-userpass"]
    assert failed == []
    s = saved[0].get_setting_vpn()
    assert s.get_secret("password") == "s3cret"
    assert fmt.setting_profile(s) == profile
    assert s.get_data_item("x-conformance") == "keep"
    assert conncheck.problems(s) == []


def test_other_vpn_types_are_left_alone():
    con = fixture("legacy-userpass")
    con.get_setting_vpn().set_property("service-type", "org.freedesktop.NetworkManager.openvpn")
    assert migrate.migrate([con], lambda c: None, lambda c: None) == ([], [])


@pytest.mark.parametrize("profile", ["", "%%%", "профиль", "/w=="])
def test_unreadable_profile_does_not_stop_the_others(profile):
    bad = fixture("legacy-userpass")
    bad.get_setting_vpn().add_data_item("profile", profile)
    bad.get_setting_connection().set_property("id", "bad")
    saved = []
    moved, failed = migrate.migrate([bad, fixture("legacy-userpass")], lambda c: None, saved.append)
    assert moved == ["legacy-userpass"]
    assert [name for name, _ in failed] == ["bad"]
    assert len(saved) == 1


@pytest.mark.parametrize("failing", ["fetch", "save"])
def test_networkmanager_error_does_not_stop_the_others(failing):
    calls = []

    def fail_first(con):
        calls.append(con)
        if len(calls) == 1:
            raise GLib.Error("not authorized")

    steps = {"fetch": lambda c: None, "save": lambda c: None, failing: fail_first}
    moved, failed = migrate.migrate([fixture("legacy-userpass"), fixture("legacy-userpass")],
                                    steps["fetch"], steps["save"])
    assert moved == ["legacy-userpass"]
    assert [(name, e.message) for name, e in failed] == [("legacy-userpass", "not authorized")]
