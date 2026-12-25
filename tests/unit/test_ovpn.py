# SPDX-License-Identifier: GPL-2.0-or-later
from nm_openvpn3 import ovpn

PROFILE = """\
client
dev tun
# remote commented.example.com 1
remote vpn.example.net 1194 udp
remote vpn2.example.net
auth-user-pass
static-challenge "Enter OTP" 1
<ca>
-----BEGIN CERTIFICATE-----
remote not-a-directive.example.com
-----END CERTIFICATE-----
</ca>
"""


def test_needs_user_pass():
    assert ovpn.needs_user_pass(PROFILE)
    assert not ovpn.needs_user_pass("client\nremote vpn.example.net\n")


def test_first_remote_skips_comments():
    assert ovpn.first_remote(PROFILE) == "vpn.example.net"
    assert ovpn.first_remote("remote 192.0.2.10\n") == "192.0.2.10"
    assert ovpn.first_remote("client\n") is None


def test_inline_blocks_are_not_directives():
    text = "<ca>\nauth-user-pass\n</ca>\nclient\n"
    assert not ovpn.needs_user_pass(text)


def test_remote_inside_connection_block():
    text = "client\n<connection>\nremote vpn1.example.net 1194\n</connection>\n"
    assert ovpn.first_remote(text) == "vpn1.example.net"


def test_only_newlines_end_a_line():
    """Like openvpn3 and the import: a comment goes on past other separators."""
    for sep in ("\u2028", "\x0c", "\x0b", "\x85", "\r"):
        assert not ovpn.needs_user_pass(f"client\n# foo{sep}auth-user-pass\n")
    assert ovpn.needs_user_pass("client\r\nauth-user-pass\r\n")


def test_comment_after_an_opening_tag():
    text = "<key> # don't share\nauth-user-pass\n</key>\n<ca> ; x\nauth-user-pass\n</ca>\n"
    assert list(ovpn.directives(text)) == [("key", [], True), ("ca", [], True)]


def test_connection_block_only_gives_the_remote():
    text = "<connection> # one\nremote a\nauth-user-pass\n<ca>\n</connection>\nclient\n"
    assert list(ovpn.directives(text)) == [("remote", ["a"], False), ("client", [], False)]
