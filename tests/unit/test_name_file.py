# SPDX-License-Identifier: GPL-2.0-or-later
import os

from gi.repository import GLib

PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "nm-openvpn3-service.name.in")


def test_private_connections_are_supported():
    # NetworkManager 1.58 and later refuses to activate them without it.
    kf = GLib.KeyFile()
    kf.load_from_file(PATH, GLib.KeyFileFlags.NONE)
    assert kf.get_boolean("VPN Connection", "supports-safe-private-file-access")
