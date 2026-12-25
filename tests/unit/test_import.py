# SPDX-License-Identifier: GPL-2.0-or-later
"""Import/export through the built libnm plugin, the way nmcli uses it."""

import base64
import json
import os
import stat

import gi
import pytest

gi.require_version("NM", "1.0")
from gi.repository import GLib, NM  # noqa: E402

import conncheck  # noqa: E402
import nmjson  # noqa: E402

PLUGIN_DIR = os.environ.get("OPENVPN3_PLUGIN_DIR")
pytestmark = pytest.mark.skipif(not PLUGIN_DIR, reason="needs the built plugin (meson test)")

SERVICE = "org.freedesktop.NetworkManager.openvpn3"
PEM = "-----BEGIN CERTIFICATE-----\nMIIBsyntheticTESTDATA\n-----END CERTIFICATE-----\n"


@pytest.fixture(scope="module")
def plugin():
    path = os.path.join(PLUGIN_DIR, "libnm-vpn-plugin-openvpn3.so")
    return NM.VpnEditorPlugin.load(path, SERVICE)


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def vpn(con):
    s = con.get_setting_vpn()
    return s, base64.b64decode(s.get_secret("profile")).decode()


def test_plugin_properties(plugin):
    assert plugin.props.service == SERVICE
    caps = plugin.get_capabilities()
    assert caps & NM.VpnEditorPluginCapability.IMPORT
    assert caps & NM.VpnEditorPluginCapability.EXPORT


def test_inline_credentials_move_into_connection(plugin, tmp_path):
    path = write(tmp_path, "office.ovpn",
                 "client\nremote vpn.example.net 1194\n"
                 "<auth-user-pass>\ntestuser\ns3cret\n</auth-user-pass>\n"
                 f"<ca>\n{PEM}</ca>\n")
    con = plugin.import_(path)
    s, config = vpn(con)
    assert con.get_id() == "office"
    assert s.get_service_type() == SERVICE
    assert s.get_data_item("username") == "testuser"
    assert s.get_secret("password") == "s3cret"
    assert s.get_data_item("password-flags") == "0"
    assert "s3cret" not in config and "testuser" not in config
    assert "auth-user-pass\n" in config
    assert f"<ca>\n{PEM}</ca>\n" in config


def test_credentials_block_followed_by_other_block(plugin, tmp_path):
    path = write(tmp_path, "a.ovpn",
                 "client\nremote 192.0.2.1\n<auth-user-pass>\ntestuser\npw\n</auth-user-pass>\n"
                 f"<ca>\n{PEM}</ca>\n")
    s, config = vpn(plugin.import_(path))
    assert s.get_data_item("username") == "testuser"
    assert s.get_secret("password") == "pw"
    assert "<ca>" in config


def test_referenced_files_are_inlined(plugin, tmp_path):
    (tmp_path / "keys").mkdir()
    write(tmp_path, "keys/ca.crt", PEM)
    write(tmp_path, "keys/ta.key", "-----BEGIN OpenVPN Static key V1-----\n00ff\n-----END OpenVPN Static key V1-----\n")
    write(tmp_path, "creds.txt", "testuser\npw-from-file\n")
    path = write(tmp_path, "files.ovpn",
                 "client\nremote vpn.example.net 443 tcp\nca keys/ca.crt\n"
                 "tls-auth \"keys/ta.key\" 1\nauth-user-pass creds.txt\n")
    s, config = vpn(plugin.import_(path))
    assert "ca keys/ca.crt" not in config
    assert f"<ca>\n{PEM}</ca>\n" in config
    assert "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----" in config
    assert "key-direction 1\n" in config
    assert s.get_data_item("username") == "testuser"
    assert s.get_secret("password") == "pw-from-file"
    assert "creds.txt" not in config


def test_prompted_password_is_agent_owned(plugin, tmp_path):
    path = write(tmp_path, "p.ovpn", "client\nremote vpn.example.net\nauth-user-pass\n")
    s, _ = vpn(plugin.import_(path))
    assert s.get_secret("password") is None
    assert s.get_data_item("password-flags") == str(int(NM.SettingSecretFlags.AGENT_OWNED))
    assert s.get_data_item("challenge-response-flags") == str(int(NM.SettingSecretFlags.NOT_SAVED))


def test_certificate_only_profile_has_no_password(plugin, tmp_path):
    path = write(tmp_path, "c.ovpn", f"client\nremote vpn.example.net\n<ca>\n{PEM}</ca>\n")
    s, config = vpn(plugin.import_(path))
    assert "auth-user-pass" not in config
    assert s.get_data_item("username") is None


def test_commented_directive_is_not_credentials(plugin, tmp_path):
    path = write(tmp_path, "k.ovpn", "client\nremote vpn.example.net\n#auth-user-pass\n")
    s, config = vpn(plugin.import_(path))
    assert "\nauth-user-pass\n" not in config
    assert s.get_data_item("password-flags") is None


@pytest.mark.parametrize("text,msg", [
    ("client\nremote vpn.example.net\npkcs12 missing.p12\n", "Cannot read file"),
    ("client\nremote vpn.example.net\n<ca>\nabc\n", "Unterminated"),
    ("dev tun\nremote vpn.example.net\n", "Not an OpenVPN client profile"),
    ("client\nremote vpn.example.net\nca missing.crt\n", "Cannot read file"),
    ("client\nremote vpn.example.net\nca .\n", "not a regular file"),
    ("tls-client\nremote vpn.example.net\n", "Not an OpenVPN client profile"),
    ("client\n<connection>\nremote a\nauth-user-pass\n</connection>\n", "auth-user-pass"),
    ("client\n<connection>\nremote a\n<auth-user-pass>\nu\np\n</auth-user-pass>\n</connection>\n",
     "auth-user-pass"),
])
def test_invalid_profiles(plugin, tmp_path, text, msg):
    path = write(tmp_path, "bad.ovpn", text)
    with pytest.raises(GLib.Error, match=msg):
        plugin.import_(path)


def test_wrong_extension_is_rejected(plugin, tmp_path):
    path = write(tmp_path, "profile.txt", "client\nremote vpn.example.net\n")
    with pytest.raises(GLib.Error):
        plugin.import_(path)


def test_export_omits_credentials(plugin, tmp_path):
    src = write(tmp_path, "e.ovpn",
                "client\nremote vpn.example.net\n<auth-user-pass>\ntestuser\npw\n</auth-user-pass>\n")
    con = plugin.import_(src)
    out = str(tmp_path / "out.ovpn")
    assert plugin.export(out, con)
    text = open(out).read()
    assert "pw" not in text.split("remote vpn.example.net")[1]
    assert "auth-user-pass\n" in text
    assert plugin.get_suggested_filename(con) == "e.ovpn"
    # Round trip keeps the profile.
    again = plugin.import_(out)
    assert vpn(again)[1] == vpn(con)[1]


def test_stored_values_are_single_line(plugin, tmp_path):
    # Some settings backends (netplan) mangle multi-line values.
    path = write(tmp_path, "m.ovpn", f"client\nremote vpn.example.net\n<ca>\n{PEM}</ca>\n")
    s = plugin.import_(path).get_setting_vpn()
    for key in s.get_data_keys():
        assert "\n" not in s.get_data_item(key)


def test_pkcs12_file_is_embedded(plugin, tmp_path):
    from pkihelp import p12
    data, _, _ = p12()
    (tmp_path / "client.p12").write_bytes(data)
    path = write(tmp_path, "p.ovpn", "client\nremote vpn.example.net\npkcs12 client.p12\n")
    s, config = vpn(plugin.import_(path))
    assert "pkcs12 client.p12" not in config
    b64 = config.split("<pkcs12>\n")[1].split("</pkcs12>")[0]
    assert base64.b64decode("".join(b64.split())) == data
    assert s.get_data_item("cert-pass-flags") == str(int(NM.SettingSecretFlags.AGENT_OWNED))


def test_encrypted_key_needs_passphrase(plugin, tmp_path):
    from pkihelp import pem_key
    write(tmp_path, "client.key", pem_key(b"keypass"))
    path = write(tmp_path, "k.ovpn", f"client\nremote vpn.example.net\n<ca>\n{PEM}</ca>\ncert c.crt\nkey client.key\n")
    write(tmp_path, "c.crt", PEM)
    s, config = vpn(plugin.import_(path))
    assert "ENCRYPTED PRIVATE KEY" in config
    assert s.get_data_item("cert-pass-flags") == str(int(NM.SettingSecretFlags.AGENT_OWNED))


def test_plain_key_needs_no_passphrase(plugin, tmp_path):
    from pkihelp import pem_key
    path = write(tmp_path, "n.ovpn", f"client\nremote vpn.example.net\n<key>\n{pem_key()}</key>\n")
    s, _ = vpn(plugin.import_(path))
    assert s.get_data_item("cert-pass-flags") is None


def test_profile_is_a_system_owned_secret(plugin, tmp_path):
    path = write(tmp_path, "s.ovpn", f"client\nremote vpn.example.net 1194\n<ca>\n{PEM}</ca>\n")
    s = plugin.import_(path).get_setting_vpn()
    assert s.get_data_item("profile") is None
    assert s.get_data_item("profile-flags") == "0"
    assert s.get_data_item("remote") == "vpn.example.net"
    assert conncheck.problems(s) == []


def test_remote_inside_connection_block(plugin, tmp_path):
    path = write(tmp_path, "b.ovpn", "client\n<connection>\nremote vpn1.example.net 1194\n</connection>\n"
                 "<connection>\nremote vpn2.example.net\nca not-inlined.crt\n</connection>\n")
    s, config = vpn(plugin.import_(path))
    assert s.get_data_item("remote") == "vpn1.example.net"
    assert "<connection>\nremote vpn1.example.net 1194\n</connection>\n" in config
    assert "ca not-inlined.crt" in config


def test_unterminated_connection_block(plugin, tmp_path):
    path = write(tmp_path, "u.ovpn", "client\n<connection>\nremote vpn.example.net\n")
    with pytest.raises(GLib.Error, match="Unterminated <connection>"):
        plugin.import_(path)


def test_export_is_private(plugin, tmp_path):
    con = plugin.import_(write(tmp_path, "x.ovpn", "client\nremote vpn.example.net\n"))
    out = tmp_path / "out.ovpn"
    out.write_text("old")
    out.chmod(0o644)
    assert plugin.export(str(out), con)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_export_without_secret_profile_explains(plugin, tmp_path):
    con = plugin.import_(write(tmp_path, "y.ovpn", "client\nremote vpn.example.net\n"))
    con.get_setting_vpn().remove_secret("profile")
    with pytest.raises(GLib.Error, match="stored as a secret"):
        plugin.export(str(tmp_path / "y-out.ovpn"), con)


def credentials(plugin, tmp_path, text):
    s, config = vpn(plugin.import_(write(tmp_path, "cred.ovpn", f"client\nremote vpn.example.net\n{text}")))
    assert config.count("auth-user-pass") == 1
    return s.get_data_item("username"), s.get_secret("password")


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_credentials_keep_their_spaces(plugin, tmp_path, eol):
    creds = eol.join((" test user ", "  p w  ", ""))
    (tmp_path / "creds.txt").write_bytes(creds.encode())
    want = (" test user ", "  p w  ")
    assert credentials(plugin, tmp_path, "auth-user-pass creds.txt\n") == want
    (tmp_path / "in.ovpn").write_bytes(
        f"client\nremote a\n<auth-user-pass>\n{creds}</auth-user-pass>\n".encode())
    s, _ = vpn(plugin.import_(str(tmp_path / "in.ovpn")))
    assert (s.get_data_item("username"), s.get_secret("password")) == want


def test_last_credentials_win_completely(plugin, tmp_path):
    write(tmp_path, "creds.txt", "fileuser\nfilepw\n")
    assert credentials(plugin, tmp_path,
                       "auth-user-pass creds.txt\n<auth-user-pass>\nuserB\n</auth-user-pass>\n") == ("userB", None)


def test_auth_user_pass_inline_marker(plugin, tmp_path):
    assert credentials(plugin, tmp_path, "auth-user-pass [inline]\n<auth-user-pass>\nu\np\n</auth-user-pass>\n") \
        == ("u", "p")


def test_credentials_file_stays_in_the_profile_directory(plugin, tmp_path):
    """Its first line goes to the server as the username: a profile must not
    choose which of the user's files that is."""
    home = tmp_path / "home"
    (home / "sub").mkdir(parents=True)
    write(home, "sub/creds", "u\np\n")
    write(tmp_path, "secret", "token\n")
    (home / "link").symlink_to(tmp_path / "secret")
    (tmp_path / "home2").mkdir()
    write(tmp_path, "home2/creds", "u\np\n")
    assert credentials(plugin, home, "auth-user-pass sub/creds\n") == ("u", "p")
    for ref in ("../secret", "link", "../home2/creds", str(home / "sub/creds")):
        with pytest.raises(GLib.Error, match="next to the profile"):
            credentials(plugin, home, f"auth-user-pass {ref}\n")
    # Other files may live anywhere.
    write(tmp_path, "ca.crt", PEM)
    vpn(plugin.import_(write(home, "o.ovpn", "client\nremote a\nca ../ca.crt\n")))


@pytest.mark.parametrize("data,msg", [
    (b"# CN=M\xfcller\n" + PEM.encode(), "not UTF-8 text"),
    (b"0\x82\0\x01", "not UTF-8 text"),
    (b"a\0b", "not UTF-8 text"),
    (b"a" * (1024 * 1024 + 1), "larger than"),
])
def test_unusable_files(plugin, tmp_path, data, msg):
    (tmp_path / "ca.crt").write_bytes(data)
    with pytest.raises(GLib.Error, match=f"ca.crt: .*{msg}"):
        plugin.import_(write(tmp_path, "f.ovpn", "client\nremote a\nca ca.crt\n"))
    (tmp_path / "g.ovpn").write_bytes(b"client\nremote a\n#" + data)
    with pytest.raises(GLib.Error, match=f"g.ovpn: .*{msg}"):
        plugin.import_(str(tmp_path / "g.ovpn"))


def test_fifo_does_not_hang(plugin, tmp_path):
    for name in ("fifo", "fifo.ovpn"):
        os.mkfifo(tmp_path / name)
    for path in (write(tmp_path, "f.ovpn", "client\nremote a\nca fifo\n"), str(tmp_path / "fifo.ovpn")):
        with pytest.raises(GLib.Error, match="not a regular file"):
            plugin.import_(path)


def test_byte_order_mark_is_skipped(plugin, tmp_path):
    (tmp_path / "ca.crt").write_bytes(b"\xef\xbb\xbf" + PEM.encode())
    (tmp_path / "b.ovpn").write_bytes(b"\xef\xbb\xbfclient\nremote a\nca ca.crt\n")
    _, config = vpn(plugin.import_(str(tmp_path / "b.ovpn")))
    assert config == f"client\nremote a\n<ca>\n{PEM}</ca>\n"


def test_file_cannot_close_its_block(plugin, tmp_path):
    write(tmp_path, "ca.crt", f"{PEM} </ca>\nroute 192.0.2.0\n<ca>\n")
    with pytest.raises(GLib.Error, match="ca.crt: .*</ca>"):
        plugin.import_(write(tmp_path, "x.ovpn", "client\nremote a\nca ca.crt\n"))


def test_inline_markers(plugin, tmp_path):
    path = write(tmp_path, "i.ovpn", "client\nremote a\ntls-auth [inline] 1\n<tls-auth>\nAA\n</tls-auth>\n"
                 f"ca [inline]\n<ca>\n{PEM}</ca>\n")
    assert vpn(plugin.import_(path))[1] == \
        f"client\nremote a\nkey-direction 1\n<tls-auth>\nAA\n</tls-auth>\n<ca>\n{PEM}</ca>\n"


def test_quoted_and_escaped_file_names(plugin, tmp_path):
    write(tmp_path, "my ca.crt", PEM)
    for ref in ("my\\ ca.crt", "'my ca.crt'", '"my\\ ca.crt"'):
        _, config = vpn(plugin.import_(write(tmp_path, "q.ovpn", f"client\nremote a\nca {ref}\n")))
        assert f"<ca>\n{PEM}</ca>\n" in config


def test_comment_after_an_opening_tag(plugin, tmp_path):
    from pkihelp import pem_key
    path = write(tmp_path, "t.ovpn", f"client\nremote a\n<key> # don't share\n{pem_key(b'keypass')}</key>\n"
                 "<auth-user-pass> ; creds\nu\np\n</auth-user-pass>\n")
    s, config = vpn(plugin.import_(path))
    assert "<key>\n" in config
    assert s.get_data_item("cert-pass-flags") == "1"
    assert s.get_secret("password") == "p"


def test_tls_client_and_pull_is_a_client(plugin, tmp_path):
    assert plugin.import_(write(tmp_path, "t.ovpn", "tls-client\npull\nremote a\n"))


def test_file_names(plugin, tmp_path):
    for name, con_id in (("Office.OVPN", "Office"), ("a.Conf", "a"), (".ovpn", ".ovpn")):
        assert plugin.import_(write(tmp_path, name, "client\nremote a\n")).get_id() == con_id


def test_export_replaces_a_symlink_only(plugin, tmp_path):
    con = plugin.import_(write(tmp_path, "x.ovpn", "client\nremote vpn.example.net\n"))
    target, link = tmp_path / "target", tmp_path / "link.ovpn"
    target.write_text("old")
    target.chmod(0o644)
    link.symlink_to(target)
    assert plugin.export(str(link), con)
    assert target.read_text() == "old" and stat.S_IMODE(target.stat().st_mode) == 0o644
    assert not link.is_symlink() and stat.S_IMODE(link.stat().st_mode) == 0o600


def test_export_to_a_directory_is_refused(plugin, tmp_path):
    con = plugin.import_(write(tmp_path, "x.ovpn", "client\nremote vpn.example.net\n"))
    out = tmp_path / "dir"
    out.mkdir(mode=0o755)
    (tmp_path / "link").symlink_to(out)
    for path in (out, tmp_path / "link"):
        with pytest.raises(GLib.Error, match="not a regular file"):
            plugin.export(str(path), con)
    assert stat.S_IMODE(out.stat().st_mode) == 0o755


EXPECTED = os.path.join(os.path.dirname(__file__), "..", "conformance", "expected")
PROFILES = os.path.join(os.path.dirname(__file__), "..", "conformance", "profiles")


@pytest.mark.parametrize("name", sorted(f[:-5] for f in os.listdir(PROFILES) if f.endswith(".ovpn")))
def test_import_matches_documented_connection(plugin, name):
    """The core side of the front-end boundary: changing what import writes
    changes these files and docs/connection-format.md with them."""
    got = nmjson.to_dict(plugin.import_(os.path.join(PROFILES, f"{name}.ovpn")))["vpn"]
    # Readable in a diff: the profile as lines instead of base64.
    got["secrets"]["profile"] = base64.b64decode(got["secrets"]["profile"]).decode().splitlines()
    path = os.path.join(EXPECTED, f"{name}.json")
    if os.environ.get("OPENVPN3_UPDATE_EXPECTED"):
        with open(path, "w") as f:
            json.dump(got, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        assert got == json.load(f)
