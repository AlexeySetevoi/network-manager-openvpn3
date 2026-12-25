# SPDX-License-Identifier: GPL-2.0-or-later
"""The editor page, loaded through libnm like GNOME Settings (GTK 4) or
nm-connection-editor (GTK 3) do. OPENVPN3_EDITOR_GTK=3 selects GTK 3; one
process can only load one GTK.

Needs a display; run under a headless GDK backend (e.g. broadway).
"""

import base64
import gc
import os
import time

import gi
import pytest

gi.require_version("NM", "1.0")
GTK = os.environ.get("OPENVPN3_EDITOR_GTK", "4")
gi.require_version("Gtk", f"{GTK}.0")
from gi.repository import Gio, GLib, NM  # noqa: E402

import nmjson  # noqa: E402

PLUGIN_DIR = os.environ.get("OPENVPN3_PLUGIN_DIR")
SERVICE = "org.freedesktop.NetworkManager.openvpn3"
PROFILE = "client\nremote vpn.example.net 1194\nauth-user-pass\n"

# GTK 4.14 reports success from init_check() without any display and then
# crashes, so require one to be configured explicitly.
HAVE_DISPLAY = any(os.environ.get(v) for v in ("DISPLAY", "WAYLAND_DISPLAY", "BROADWAY_DISPLAY"))
if HAVE_DISPLAY:
    from gi.repository import Gtk  # noqa: E402
    HAVE_DISPLAY = Gtk.init_check() if GTK == "4" else Gtk.init_check(None)[0]

if os.environ.get("OPENVPN3_EDITOR_TEST_REQUIRED") and not (PLUGIN_DIR and HAVE_DISPLAY):
    raise RuntimeError("editor test required but no plugin build or display available")

pytestmark = pytest.mark.skipif(not (PLUGIN_DIR and HAVE_DISPLAY),
                                reason="needs the built plugin and a display")


def connection(legacy=False):
    con = NM.SimpleConnection.new()
    s_con = NM.SettingConnection.new()
    s_con.set_property(NM.SETTING_CONNECTION_ID, "office")
    s_con.set_property(NM.SETTING_CONNECTION_TYPE, "vpn")
    con.add_setting(s_con)
    s_vpn = NM.SettingVpn.new()
    s_vpn.set_property(NM.SETTING_VPN_SERVICE_TYPE, SERVICE)
    if legacy:
        s_vpn.add_data_item("profile", base64.b64encode(PROFILE.encode()).decode())
    else:
        s_vpn.add_data_item("profile-flags", "0")
        s_vpn.add_data_item("remote", "vpn.example.net")
        s_vpn.add_secret("profile", base64.b64encode(PROFILE.encode()).decode())
    s_vpn.add_data_item("username", "testuser")
    s_vpn.add_data_item("password-flags", "1")
    s_vpn.add_data_item("challenge-response-flags", "2")
    con.add_setting(s_vpn)
    return con


def children(widget):
    if GTK == "3":
        return widget.get_children() if isinstance(widget, Gtk.Container) else []
    found, child = [], widget.get_first_child()
    while child is not None:
        found.append(child)
        child = child.get_next_sibling()
    return found


def walk(widget):
    for child in children(widget):
        yield child
        yield from walk(child)


def entries(widget):
    # Grid children come back in reverse attach order on GTK 3.
    found = [w for w in walk(widget) if isinstance(w, Gtk.Entry)]
    return sorted(found, key=lambda w: widget.child_get_property(w, "top-attach")) if GTK == "3" else found


def labels(widget):
    return [w.get_text() for w in walk(widget) if isinstance(w, Gtk.Label)]


@pytest.fixture(scope="module")
def plugin():
    return nmjson.load_plugin()


def test_editor_shows_and_saves(plugin):
    con = connection()
    editor = plugin.get_editor(con)
    widget = editor.get_widget()
    assert "vpn.example.net" in labels(widget)
    user, password, cert_pass = entries(widget)
    assert user.get_text() == "testuser"
    assert user.get_visible() and password.get_visible()
    assert not cert_pass.get_visible()  # the profile has no private key

    changed = []
    editor.connect("changed", lambda *_: changed.append(True))
    user.set_text("otheruser")
    assert changed

    out = connection()
    assert editor.update_connection(out)
    s_vpn = out.get_setting_vpn()
    assert s_vpn.get_data_item("username") == "otheruser"
    assert base64.b64decode(s_vpn.get_secret("profile")).decode() == PROFILE
    assert s_vpn.get_data_item("password-flags") == "1"
    assert s_vpn.get_secret("password") is None


def test_editor_requires_a_profile(plugin):
    con = connection(legacy=True)
    con.get_setting_vpn().remove_data_item("profile")
    editor = plugin.get_editor(con)
    assert "No profile loaded yet" in labels(editor.get_widget())
    with pytest.raises(gi.repository.GLib.Error):
        editor.update_connection(connection())


def test_editor_without_secret_profile_does_not_save(plugin):
    con = connection()
    con.get_setting_vpn().remove_secret("profile")
    editor = plugin.get_editor(con)
    assert "The profile is stored as a secret and was not provided" in labels(editor.get_widget())
    with pytest.raises(gi.repository.GLib.Error, match="stored as a secret"):
        editor.update_connection(connection())


def test_editor_key_passphrase_for_pkcs12(plugin):
    con = connection()
    s_vpn = con.get_setting_vpn()
    s_vpn.add_secret("profile", base64.b64encode(
        b"client\nremote vpn.example.net\n<pkcs12>\nAAAA\n</pkcs12>\n").decode())
    s_vpn.remove_data_item("password-flags")
    s_vpn.remove_data_item("username")
    s_vpn.add_data_item("cert-pass-flags", "1")
    editor = plugin.get_editor(con)
    user, password, cert_pass = entries(editor.get_widget())
    assert cert_pass.get_visible() and not user.get_visible()
    cert_pass.set_text("p12pass")
    out = connection()
    assert editor.update_connection(out)
    s_out = out.get_setting_vpn()
    assert s_out.get_data_item("username") is None
    assert s_out.get_data_item("cert-pass-flags") == "1"


# -- "Load from file", through the real file dialog -------------------------

def until(condition):
    """Runs the main loop until @condition."""
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timeout"
        GLib.MainContext.default().iteration(False)
        time.sleep(0.005)


def file_dialog():
    windows = Gtk.Window.get_toplevels() if GTK == "4" else Gtk.Window.list_toplevels()
    return next((w for w in windows if isinstance(w, Gtk.FileChooserDialog) and w.get_visible()), None)


def show(widget):
    window = Gtk.Window()
    if GTK == "4":
        window.set_child(widget)
        window.present()
    else:
        window.add(widget)
        window.show()
    return window


def pick_file(widget, path, before_accept=lambda: None):
    """Clicks "Load from file" and accepts @path in the dialog."""
    accepted = []

    def step():
        dialog = file_dialog()
        if dialog is None:
            return True
        file = Gio.File.new_for_path(str(path))
        chosen = dialog.get_file()
        if chosen is None or not chosen.equal(file):
            dialog.set_file(file)
            return True
        before_accept()
        accepted.append(True)
        dialog.response(Gtk.ResponseType.ACCEPT)
        return False

    GLib.timeout_add(50, step)
    button = next(w for w in walk(widget) if isinstance(w, Gtk.Button) and "Load" in (w.get_label() or ""))
    button.emit("clicked")  # GTK 3 runs the dialog in here
    until(lambda: accepted and file_dialog() is None)


def load(plugin, con, path):
    """The connection saved after loading @path into the editor of @con."""
    editor = plugin.get_editor(con)
    window = show(editor.get_widget())
    changed = []
    editor.connect("changed", lambda *_: changed.append(True))
    pick_file(editor.get_widget(), path)
    until(lambda: changed)
    assert editor.update_connection(con)
    window.destroy()
    return con.get_setting_vpn()


def test_loading_keeps_what_is_not_the_profile(plugin, tmp_path):
    con = connection()
    s_vpn = con.get_setting_vpn()
    s_vpn.add_data_item("someone-elses", "kept")
    s_vpn.add_data_item("cert-pass-flags", "1")
    s_vpn.set_property(NM.SETTING_VPN_TIMEOUT, 180)
    s_vpn.set_property(NM.SETTING_VPN_PERSISTENT, True)
    s_vpn.add_secret("cert-pass", "old")
    path = tmp_path / "new.ovpn"
    path.write_text("client\nremote new.example.net\n")

    s_vpn = load(plugin, con, path)
    assert {k: s_vpn.get_data_item(k) for k in s_vpn.get_data_keys()} == \
        {"profile-flags": "0", "remote": "new.example.net", "someone-elses": "kept"}
    assert s_vpn.get_secret_keys() == ["profile"]
    assert base64.b64decode(s_vpn.get_secret("profile")).decode() == path.read_text()
    assert s_vpn.get_timeout() == 180 and s_vpn.get_persistent()


def test_loaded_password_goes_where_the_menu_says(plugin, tmp_path):
    path = tmp_path / "new.ovpn"
    path.write_text("client\nremote new.example.net\n<auth-user-pass>\nnewuser\nnewpw\n</auth-user-pass>\n")
    s_vpn = load(plugin, connection(), path)
    assert s_vpn.get_data_item("username") == "newuser"
    assert s_vpn.get_secret("password") == "newpw"
    assert s_vpn.get_data_item("password-flags") == "1"
    assert s_vpn.get_data_item("challenge-response-flags") == "2"


def test_page_closed_while_the_file_dialog_is_open(plugin, tmp_path):
    path = tmp_path / "new.ovpn"
    path.write_text("client\nremote new.example.net\n")
    host = {"editor": plugin.get_editor(connection())}
    changed = []
    host["editor"].connect("changed", lambda *_: changed.append(True))
    widget = host["editor"].get_widget()
    host["window"] = show(widget)

    def close():
        host.pop("window").destroy()
        host.clear()
        gc.collect()

    pick_file(widget, path, before_accept=close)
    for _ in range(20):
        GLib.MainContext.default().iteration(False)
    assert not changed


def test_widgets_may_outlive_the_editor(plugin):
    host = {"editor": plugin.get_editor(connection())}
    changed = []
    host["editor"].connect("changed", lambda *_: changed.append(True))
    widget = host["editor"].get_widget()
    user = entries(widget)[0]
    check = next(w for w in walk(widget) if isinstance(w, Gtk.CheckButton))
    host.clear()
    gc.collect()
    user.set_text("x")
    check.set_active(True)
    assert not changed
