# SPDX-License-Identifier: GPL-2.0-or-later
import base64
import logging

import gi
import pytest

gi.require_version("NM", "1.0")
from gi.repository import GLib, NM  # noqa: E402

from nm_openvpn3 import connection as fmt  # noqa: E402
from nm_openvpn3 import service  # noqa: E402
from nm_openvpn3 import openvpn3 as ov3  # noqa: E402
from fake_openvpn3 import USERPASS, FakeClient, fake_snapshot, log, start, status  # noqa: E402

PROFILE = "client\ndev tun\nremote vpn.example.net 1194\nauth-user-pass\n"


def make_connection(password="s3cret", username="testuser", config=PROFILE, cert_pass=None,
                    profile_flags="0"):
    """profile_flags None: the layout before 0.2.0, the profile in vpn.data."""
    con = NM.SimpleConnection.new()
    s_con = NM.SettingConnection.new()
    s_con.set_property(NM.SETTING_CONNECTION_ID, "test-vpn")
    s_con.set_property(NM.SETTING_CONNECTION_TYPE, NM.SETTING_VPN_SETTING_NAME)
    con.add_setting(s_con)
    s_vpn = NM.SettingVpn.new()
    s_vpn.set_property(NM.SETTING_VPN_SERVICE_TYPE, fmt.SERVICE_TYPE)
    encoded = base64.b64encode(config.encode()).decode()
    if profile_flags is None:
        s_vpn.add_data_item(fmt.KEY_PROFILE, encoded)
    else:
        s_vpn.add_data_item(fmt.KEY_PROFILE_FLAGS, profile_flags)
        if encoded:
            s_vpn.add_secret(fmt.KEY_PROFILE, encoded)
    if "auth-user-pass" in config:
        s_vpn.add_data_item("password-flags", "0")
    if username:
        s_vpn.add_data_item(fmt.KEY_USERNAME, username)
    if password:
        s_vpn.add_secret(fmt.KEY_PASSWORD, password)
    if cert_pass:
        s_vpn.add_secret(fmt.KEY_CERT_PASS, cert_pass)
    con.add_setting(s_vpn)
    return con


@pytest.fixture(autouse=True)
def snapshot(monkeypatch):
    fake_snapshot(monkeypatch)


def test_connect_flow_reports_config():
    t, client, plugin = start(make_connection())
    assert client.imported == [("test-vpn", PROFILE)]
    status(client, ov3.CFG_OK)
    assert client.session.calls == ["ready", "connect"]
    status(client, ov3.CONN_CONNECTED)
    kinds = [e[0] for e in plugin.events]
    assert kinds == ["config", "ip4"]
    assert plugin.events[0][1]["tundev"] == "tun7"
    assert plugin.events[1][1]["domains"] == ["corp.example.com"]


def test_credentials_are_provided():
    t, client, plugin = start(make_connection())
    client.session.inputs = list(USERPASS)
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER)
    assert client.session.provided == {0: "testuser", 1: "s3cret"}
    assert client.session.calls[-1] == "connect"


def test_missing_password_noninteractive_fails():
    t, client, plugin = start(make_connection(password=None))
    client.session.inputs = list(USERPASS)
    status(client, ov3.CFG_REQUIRE_USER)
    assert ("failure", NM.VpnPluginFailure.LOGIN_FAILED) in plugin.events
    assert "disconnect" in client.session.calls


def test_challenge_asks_nm_then_continues():
    t, client, plugin = start(make_connection(), interactive=True)
    client.session.inputs = list(USERPASS) + [
        (ov3.ATTN_CREDENTIALS, ov3.GRP_CHALLENGE_DYNAMIC, 2, "dynamic_challenge", "Enter PIN", False)]
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER)
    secrets = [e for e in plugin.events if e[0] == "secrets"]
    assert secrets == [("secrets", "Enter PIN", ["challenge-response", "x-challenge-echo"])]
    assert "connect" not in client.session.calls

    con = make_connection()
    con.get_setting_vpn().add_secret(fmt.KEY_CHALLENGE, "123456")
    t.new_secrets(con)
    assert client.session.provided[2] == "123456"
    assert client.session.calls[-1] == "connect"


def test_auth_failed_reports_login_failure():
    t, client, plugin = start(make_connection())
    status(client, ov3.CFG_OK)
    status(client, ov3.CONN_AUTH_FAILED, "bad password")
    assert plugin.events == [("failure", NM.VpnPluginFailure.LOGIN_FAILED)]
    assert client.bus.handlers == {}
    assert client.session.calls[-1] == "disconnect"


def test_drop_after_connect_only_disconnects():
    t, client, plugin = start(make_connection())
    status(client, ov3.CFG_OK)
    status(client, ov3.CONN_CONNECTED)
    plugin.events.clear()
    status(client, ov3.CONN_FAILED)
    assert plugin.events == [("disconnect",)]


def test_reconnect_resends_config():
    t, client, plugin = start(make_connection())
    status(client, ov3.CFG_OK)
    status(client, ov3.CONN_CONNECTED)
    status(client, ov3.CONN_RECONNECTING)
    status(client, ov3.CONN_CONNECTED)
    assert [e[0] for e in plugin.events] == ["config", "ip4", "config", "ip4"]


LOGIN_URL = "https://vpn.example.net/auth?state=x"


@pytest.fixture
def launches(monkeypatch):
    """Login page launches as [url, users, done]; done(ok) finishes one."""
    calls = []
    monkeypatch.setattr(service.desktop, "open_url",
                        lambda url, users, done: calls.append((url, users, done)) or "testuser")
    return calls


def test_web_auth_opens_browser_and_waits(launches):
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL)
    (url, users, done), = launches
    assert (url, users) == (LOGIN_URL, None)
    done(True)
    assert plugin.events == []
    status(client, ov3.CONN_CONNECTED)
    assert [e[0] for e in plugin.events] == ["config", "ip4"]


def test_web_auth_without_desktop_fails(monkeypatch):
    def no_user(url, users, done):
        raise service.desktop.NoDesktopUser("no active desktop session")
    monkeypatch.setattr(service.desktop, "open_url", no_user)
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL)
    assert plugin.events == [("failure", NM.VpnPluginFailure.LOGIN_FAILED)]


@pytest.mark.parametrize("url", ["file:///etc/shadow", "http://vpn.example.net/", "https//x", "//[x"])
def test_web_auth_rejects_non_https(launches, url):
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, url)
    assert launches == []
    assert plugin.events == [("failure", NM.VpnPluginFailure.LOGIN_FAILED)]


def test_failed_launch_fails_the_login_without_the_url(launches, caplog):
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL)
    launches[0][2](False)
    assert plugin.events == [("failure", NM.VpnPluginFailure.LOGIN_FAILED)]
    assert "state=x" not in caplog.text


def test_launch_result_after_stop_is_ignored(launches, caplog):
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL)
    t.stop()
    launches[0][2](False)
    assert plugin.events == [] and caplog.records == []


def test_login_pages_are_limited(launches, monkeypatch, caplog):
    now = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: now[0])
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL + "0")
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL + "1")
    assert len(launches) == 1  # the first one is still being opened
    launches[0][2](True)
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL + "0")
    assert len(launches) == 1  # already opened
    for i in range(1, 5):
        status(client, ov3.SESS_AUTH_URL, f"{LOGIN_URL}{i}")
        launches[-1][2](True)
    assert len(launches) == 3
    assert "too many login pages" in caplog.text and "state=x" not in caplog.text
    now[0] += 61
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL + "9")
    assert len(launches) == 4
    assert plugin.events == []


def test_login_page_goes_only_to_users_of_the_connection(launches):
    con = make_connection()
    con.get_setting_connection().add_permission("user", "alice", None)
    t, client, plugin = start(con)
    status(client, ov3.SESS_AUTH_URL, LOGIN_URL)
    assert launches[0][1] == {"alice"}


def test_signals_for_other_sessions_are_ignored():
    t, client, plugin = start(make_connection())
    client.bus.emit("StatusChange", "/net/openvpn/v3/sessions/other",
                    GLib.Variant("(uus)", (2, ov3.CONN_AUTH_FAILED, "")))
    assert plugin.events == []


def test_stop_disconnects_and_unsubscribes():
    t, client, plugin = start(make_connection())
    t.stop()
    assert client.session.calls == ["disconnect"]
    assert client.bus.handlers == {}
    status(client, ov3.CONN_DISCONNECTED)
    assert plugin.events == []


def test_duplicate_status_is_handled_once():
    t, client, plugin = start(make_connection())
    client.session.inputs = list(USERPASS)
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER)
    status(client, ov3.CFG_REQUIRE_USER)
    assert client.session.calls.count("connect") == 1


def test_missing_credentials_without_queued_inputs_waits():
    t, client, plugin = start(make_connection())
    client.session.need_creds = True
    client.session.inputs = list(USERPASS)
    client.session.provided = {}
    # Ready() reports missing credentials but nothing is queued yet.
    client.session.pending_inputs = lambda: []
    status(client, ov3.CFG_OK)
    assert client.session.calls == ["ready"]
    assert plugin.events == []


PK_SLOT = [(ov3.ATTN_CREDENTIALS, ov3.GRP_PK_PASSPHRASE, 2, "pk_passphrase", "Private key passphrase", True)]


def test_pkcs12_is_expanded_before_import():
    from pkihelp import p12
    from test_pki import profile_with
    data, _, _ = p12()
    t, client, plugin = start(make_connection(config=profile_with(data), password=None, cert_pass="p12pass"))
    (_, imported), = client.imported
    assert "<pkcs12>" not in imported and "BEGIN PRIVATE KEY" in imported


def test_pkcs12_wrong_passphrase_asks_then_starts(monkeypatch):
    from pkihelp import p12
    from test_pki import profile_with
    data, _, _ = p12()
    idle = []
    monkeypatch.setattr(service.GLib, "idle_add", lambda fn: idle.append(fn))
    t, client, plugin = start(make_connection(config=profile_with(data), password=None, cert_pass="wrong"),
                              interactive=True)
    assert client.imported == []
    idle[0]()
    assert plugin.events == [("secrets", "Private key passphrase", ["cert-pass"])]
    t.new_secrets(make_connection(config=profile_with(data), password=None, cert_pass="p12pass"))
    assert len(client.imported) == 1


def test_pkcs12_wrong_passphrase_noninteractive_is_an_error():
    from pkihelp import p12
    from test_pki import profile_with
    data, _, _ = p12()
    with pytest.raises(service.PluginError):
        start(make_connection(config=profile_with(data), password=None, cert_pass="wrong"))


def test_pk_passphrase_slot_is_answered():
    t, client, plugin = start(make_connection(cert_pass="keypass"))
    client.session.inputs = list(USERPASS) + PK_SLOT
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER)
    assert client.session.provided == {0: "testuser", 1: "s3cret", 2: "keypass"}


def test_legacy_profile_in_data_still_connects():
    t, client, plugin = start(make_connection(profile_flags=None))
    assert client.imported == [("test-vpn", PROFILE)]


def test_secret_profile_wins_over_stale_data_copy():
    con = make_connection()
    con.get_setting_vpn().add_data_item(fmt.KEY_PROFILE, base64.b64encode(b"stale").decode())
    t, client, plugin = start(con)
    assert client.imported == [("test-vpn", PROFILE)]


def test_need_secrets_asks_agent_for_agent_owned_profile():
    con = make_connection(config="", profile_flags="1")
    assert service.Plugin.do_need_secrets(None, con) == NM.SETTING_VPN_SETTING_NAME


def test_need_secrets_without_system_profile_is_an_error():
    con = make_connection(config="", profile_flags="0")
    with pytest.raises(service.PluginError, match="stored as a secret"):
        service.Plugin.do_need_secrets(None, con)


def test_invalid_profile_flags_are_rejected():
    with pytest.raises(service.PluginError, match="would never store"):
        service.Plugin.do_need_secrets(None, make_connection(profile_flags="2"))


def test_new_secrets_without_profile_keep_the_session():
    t, client, plugin = start(make_connection(), interactive=True)
    client.session.inputs = list(USERPASS) + [
        (ov3.ATTN_CREDENTIALS, ov3.GRP_CHALLENGE_DYNAMIC, 2, "dynamic_challenge", "Enter PIN", False)]
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER)
    con = make_connection(config="")
    con.get_setting_vpn().add_secret(fmt.KEY_CHALLENGE, "123456")
    t.new_secrets(con)
    assert t.config == PROFILE
    assert client.session.calls[-1] == "connect"


def test_session_expiry_is_the_reason(caplog):
    caplog.set_level(logging.INFO)
    t, client, plugin = start(make_connection())
    status(client, ov3.CONN_CONNECTED)
    log(client, "[SESSION_EXPIRED] ")
    log(client, "Disconnected")
    status(client, ov3.CONN_DISCONNECTED)
    assert plugin.events[-1] == ("disconnect",)
    assert "session expired" in caplog.text
    # openvpn3 keeps such a session until told to disconnect it.
    assert client.session.calls[-1] == "disconnect"


def test_stop_while_connecting_says_where_it_was(caplog):
    caplog.set_level(logging.INFO)
    t, client, plugin = start(make_connection())
    status(client, ov3.CONN_CONNECTING)
    log(client, "Opening https://vpn.example.net/auth?state=secret-token")
    caplog.clear()
    t.stop()
    assert "status 2/6" in caplog.text and "vpn.example.net" in caplog.text
    assert "secret-token" not in caplog.text


def test_login_again_during_session_is_logged(launches, caplog):
    caplog.set_level(logging.INFO)
    t, client, plugin = start(make_connection())
    status(client, ov3.CONN_CONNECTED)
    status(client, ov3.SESS_AUTH_URL, "https://vpn.example.net/auth")
    assert "log in again" in caplog.text


@pytest.mark.parametrize("major, minor", [
    (2, ov3.CFG_ERROR), (2, ov3.CONN_FAILED), (2, ov3.CONN_DISCONNECTED), (2, ov3.CONN_DONE),
    (3, ov3.PROC_STOPPED), (3, ov3.PROC_KILLED), (2, ov3.PROC_KILLED)])
def test_fatal_statuses_as_openvpn3_sends_them(major, minor):
    t, client, plugin = start(make_connection())
    status(client, minor, major=major)
    assert plugin.events == [("failure", NM.VpnPluginFailure.CONNECT_FAILED)]
    assert client.session.calls == ["disconnect"]


def test_failed_new_tunnel_removes_the_config():
    client = FakeClient()
    client.tunnel_error = GLib.Error("no backend")
    with pytest.raises(GLib.Error, match="no backend"):
        start(make_connection(), client=client)
    assert client.removed == ["/net/openvpn/v3/configuration/cfg0"]
    assert client.bus.handlers == {}


def test_failure_after_new_tunnel_disconnects():
    client = FakeClient()
    client.session.log_forward_error = GLib.Error("gone")
    with pytest.raises(GLib.Error, match="gone"):
        start(make_connection(), client=client)
    assert client.session.calls == ["disconnect"]
    assert client.removed == []
    assert client.bus.handlers == {}


def test_malformed_url_in_the_log_does_not_block_disconnect(caplog):
    caplog.set_level(logging.INFO)
    t, client, plugin = start(make_connection())
    log(client, "see https://[x for details")
    t.stop()
    assert client.session.calls == ["disconnect"]
    assert client.bus.handlers == {}
    assert "see ? for details" in caplog.text


def test_malformed_login_url_is_not_an_internal_error(launches):
    t, client, plugin = start(make_connection())
    status(client, ov3.SESS_AUTH_URL, "https://[x")
    assert plugin.events == [] and len(launches) == 1


def test_broken_pkcs12_from_the_agent_fails_the_login():
    from pkihelp import p12
    from test_pki import profile_with
    data, _, _ = p12()
    t, client, plugin = start(make_connection(config=profile_with(data), password=None, cert_pass="wrong"),
                              interactive=True)
    t.config = profile_with(b"garbage")
    t.new_secrets(make_connection(config=profile_with(data), password=None, cert_pass="p12pass"))
    assert plugin.events == [("failure", NM.VpnPluginFailure.LOGIN_FAILED)]


def test_new_secrets_without_a_tunnel_is_a_wrong_state():
    plugin = service.Plugin.__new__(service.Plugin)
    plugin.tunnel = None
    with pytest.raises(service.PluginError) as e:
        plugin.do_new_secrets(make_connection())
    assert e.value.name == "WrongState"


def test_outstanding_secrets_request_is_not_repeated():
    t, client, plugin = start(make_connection(password=None), interactive=True)
    client.session.inputs = list(USERPASS)
    client.session.need_creds = True
    status(client, ov3.CFG_REQUIRE_USER, "Username/password credentials needed")
    status(client, ov3.CFG_REQUIRE_USER, "Private key passphrase needed to connect")
    assert [e[0] for e in plugin.events] == ["secrets"]
    t.new_secrets(make_connection(password=None))  # nothing was typed: ask again
    assert [e[0] for e in plugin.events] == ["secrets", "secrets"]


@pytest.mark.parametrize("flags, warned", [(None, True), ("0", False)])
def test_profile_readable_by_everyone_is_warned_about(caplog, flags, warned):
    plugin = service.Plugin.__new__(service.Plugin)
    plugin.client_factory, plugin.tunnel = FakeClient, None
    plugin.do_connect(make_connection(profile_flags=flags), False)
    assert ("nm-openvpn3-migrate" in caplog.text) == warned
