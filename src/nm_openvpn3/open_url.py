# SPDX-License-Identifier: GPL-2.0-or-later
"""Opens the URL read from stdin through xdg-desktop-portal.

desktop.py runs this file on its own as the desktop user. The URL carries a
one-time token: it must not show up in arguments or in the output.
"""

import sys

from gi.repository import Gio, GLib


def main():
    url = sys.stdin.read()
    if not url.lower().startswith("https://"):
        return "not an https URL"
    try:
        Gio.bus_get_sync(Gio.BusType.SESSION, None).call_sync(
            "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI", "OpenURI", GLib.Variant("(ssa{sv})", ("", url, {})),
            None, Gio.DBusCallFlags.NONE, 20_000, None)
    except GLib.Error as e:
        return f"cannot open the login page: {Gio.DBusError.get_remote_error(e) or "no session bus"}"
    return 0


if __name__ == "__main__":
    sys.exit(main())
