# SPDX-License-Identifier: GPL-2.0-or-later
import base64
import importlib.machinery
import importlib.util
import io
import os
import sys
import time

import gi

gi.require_version("NM", "1.0")
from gi.repository import GLib  # noqa: E402

PATH = os.path.join(os.path.dirname(__file__), "..", "..", "auth-dialog", "nm-openvpn3-auth-dialog.in")
loader = importlib.machinery.SourceFileLoader("auth_dialog", PATH)
spec = importlib.util.spec_from_loader("auth_dialog", loader)
ad = importlib.util.module_from_spec(spec)
loader.exec_module(ad)

PROFILE = base64.b64encode(b"client\nremote vpn.example.net\nauth-user-pass\n").decode()
CERT_ONLY = base64.b64encode(b"client\nremote vpn.example.net\n").decode()


def stdin(data, secrets=()):
    out = "".join(f"DATA_KEY={k}\nDATA_VAL={v}\n\n" for k, v in data.items())
    out += "".join(f"SECRET_KEY={k}\nSECRET_VAL={v}\n\n" for k, v in dict(secrets).items())
    return io.BytesIO((out + "DONE\n\nQUIT\n").encode())


def test_read_vpn_details():
    data, secrets = ad.read_vpn_details(stdin({"profile": PROFILE, "username": "testuser"},
                                              {"password": "pw"}))
    assert data == {"profile": PROFILE, "username": "testuser"}
    assert secrets == {"password": "pw"}


def test_read_vpn_details_requires_done():
    try:
        ad.read_vpn_details(io.BytesIO(b"DATA_KEY=a\nDATA_VAL=b\n"))
    except ValueError:
        return
    raise AssertionError("missing DONE accepted")


def test_read_vpn_details_continuation_lines():
    # libnm writes a line break inside a value as a line starting with "=".
    data, secrets = ad.read_vpn_details(stdin({"note": "a\n=b\n==c", "username": "testuser"},
                                              {"password": "p\n=w"}))
    assert data == {"note": "a\nb\n=c", "username": "testuser"}
    assert secrets == {"password": "p\nw"}


def run_main(monkeypatch, capsys, data, secrets, *args):
    monkeypatch.setattr(sys, "argv", ["dialog", "-u", "uuid", "-n", "office", "-s", "service", *args])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(stdin(data, secrets)))
    monkeypatch.setattr(ad, "wait_for_quit", lambda: None)
    ad.main()
    return capsys.readouterr().out


AGENT_PROFILE = {"profile-flags": "1", "password-flags": "1"}


def test_agent_owned_profile_is_returned(monkeypatch, capsys):
    out = run_main(monkeypatch, capsys, AGENT_PROFILE, {"profile": PROFILE, "password": "pw"})
    assert out == f"password\npw\nprofile\n{PROFILE}\n\n\n"


def test_agent_owned_profile_is_returned_in_external_ui_mode(monkeypatch, capsys):
    text = run_main(monkeypatch, capsys, AGENT_PROFILE, {"profile": PROFILE},
                    "--external-ui-mode", "-t", "challenge-response")
    kf = GLib.KeyFile()
    kf.load_from_data(text, len(text.encode()), GLib.KeyFileFlags.NONE)
    assert kf.get_string("profile", "Value") == PROFILE
    assert kf.get_boolean("profile", "IsSecret")
    assert not kf.get_boolean("profile", "ShouldAsk")
    assert kf.get_boolean("challenge-response", "ShouldAsk")


def test_line_breaks_do_not_break_the_output(monkeypatch, capsys):
    monkeypatch.setattr(ad, "gtk_prompt", lambda *a: {"password": "pw\nprofile\nother"})
    out = run_main(monkeypatch, capsys, AGENT_PROFILE, {"profile": PROFILE}, "-i")
    assert out == f"profile\n{PROFILE}\npassword\npw\n\n\n"


def test_wait_for_quit_returns_when_the_agent_is_gone():
    r, w = os.pipe()
    os.write(w, b"\n")
    os.close(w)
    start = time.monotonic()
    ad.wait_for_quit(r)
    os.close(r)
    assert time.monotonic() - start < 5


def test_plan_asks_for_missing_password():
    _, fields = ad.plan({"profile": PROFILE, "password-flags": "1"}, {}, [], False)
    assert [(f.key, f.echo, f.should_ask) for f in fields] == [("password", False, True)]


def test_plan_keeps_saved_password_unless_reprompt():
    _, fields = ad.plan({"profile": PROFILE, "password-flags": "0"}, {"password": "pw"}, [], False)
    assert not fields[0].should_ask and fields[0].value == "pw"
    _, fields = ad.plan({"profile": PROFILE, "password-flags": "0"}, {"password": "pw"}, [], True)
    assert fields[0].should_ask


def test_plan_not_saved_always_asks():
    _, fields = ad.plan({"profile": PROFILE, "password-flags": "2"}, {"password": "pw"}, [], False)
    assert fields[0].should_ask


def test_plan_certificate_only_needs_nothing():
    assert ad.plan({"profile": CERT_ONLY}, {}, [], False) == (None, [])


def test_plan_challenge_from_hints():
    msg, fields = ad.plan({"profile": PROFILE}, {}, ["challenge-response", "x-challenge-echo",
                                                     "x-vpn-message:Enter PIN"], False)
    assert msg == "Enter PIN"
    assert [(f.key, f.label, f.echo) for f in fields] == [("challenge-response", "Enter PIN", True)]


def test_external_ui_keyfile(capsys):
    _, fields = ad.plan({"profile": PROFILE, "password-flags": "1"}, {}, [], False)
    ad.external_ui("office", None, fields)
    kf = GLib.KeyFile()
    text = capsys.readouterr().out
    kf.load_from_data(text, len(text.encode()), GLib.KeyFileFlags.NONE)
    assert kf.get_integer("VPN Plugin UI", "Version") == 2
    assert "office" in kf.get_string("VPN Plugin UI", "Description")
    assert kf.get_boolean("password", "IsSecret")
    assert kf.get_boolean("password", "ShouldAsk")
    assert not kf.get_boolean("password", "ForceEcho")


def test_external_ui_echo_challenge_is_still_secret(capsys):
    _, fields = ad.plan({"profile": PROFILE}, {}, ["challenge-response", "x-challenge-echo"], False)
    ad.external_ui("office", "Enter PIN", fields)
    kf = GLib.KeyFile()
    text = capsys.readouterr().out
    kf.load_from_data(text, len(text.encode()), GLib.KeyFileFlags.NONE)
    assert kf.get_boolean("challenge-response", "IsSecret")
    assert kf.get_boolean("challenge-response", "ForceEcho")


def test_plan_asks_for_key_passphrase():
    from pkihelp import pem_key
    prof = base64.b64encode(f"client\nremote vpn.example.net\n<key>\n{pem_key(b'k')}</key>\n".encode()).decode()
    _, fields = ad.plan({"profile": prof, "cert-pass-flags": "1"}, {}, [], False)
    assert [(f.key, f.should_ask) for f in fields] == [("cert-pass", True)]


def test_plan_cert_pass_hint():
    _, fields = ad.plan({"profile": PROFILE}, {}, ["cert-pass"], False)
    assert [f.key for f in fields] == ["cert-pass"]


def test_plan_reads_profile_from_secrets():
    from pkihelp import pem_key
    prof = base64.b64encode(f"client\nremote vpn.example.net\n<key>\n{pem_key(b'kp')}</key>\n".encode()).decode()
    # No cert-pass-flags: the encrypted key in the agent's profile decides.
    _, fields = ad.plan({"profile-flags": "1"}, {"profile": prof}, [], False)
    assert [f.key for f in fields] == ["cert-pass"]


def test_plan_without_profile_follows_flags():
    # A system-owned profile is not handed to agents without permission.
    _, fields = ad.plan({"profile-flags": "0", "password-flags": "1"}, {}, [], False)
    assert [f.key for f in fields] == ["password"]
    assert ad.plan({"profile-flags": "0"}, {}, [], False) == (None, [])
