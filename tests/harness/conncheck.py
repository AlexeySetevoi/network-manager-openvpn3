# SPDX-License-Identifier: GPL-2.0-or-later
"""Checks a VPN setting against docs/connection-format.md."""

import gi

gi.require_version("NM", "1.0")
from gi.repository import NM  # noqa: E402

from nm_openvpn3 import connection as fmt  # noqa: E402
from nm_openvpn3 import ovpn, pki  # noqa: E402

# Directives naming a file; the import inlines them.
FILE_DIRECTIVES = ("ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2",
                   "crl-verify", "pkcs12")


def problems(s_vpn, with_secrets=True):
    """Problems of a VPN setting against the format, empty when it conforms.

    @with_secrets: the setting carries its secrets (a system-owned profile
    must then be there); False for a connection read without them.
    """
    if s_vpn is None:
        return ["no vpn setting"]
    get = s_vpn.get_data_item
    found = []
    if s_vpn.get_service_type() != fmt.SERVICE_TYPE:
        found.append(f"service-type is {s_vpn.get_service_type()!r}, not {fmt.SERVICE_TYPE}")
    for key in fmt.SECRETS:
        try:
            fmt.secret_flags(get, key)
        except fmt.FormatError as e:
            found.append(str(e))
    try:
        flags = fmt.profile_flags(get)
        profile = fmt.read_profile(get, s_vpn.get_secret)
    except fmt.FormatError as e:
        return found + [str(e)]
    if not fmt.profile_is_secret(get):
        found.append(f"profile is in vpn.data, not a secret (no {fmt.KEY_PROFILE_FLAGS})")
    elif get(fmt.KEY_PROFILE) is not None:
        found.append("stale profile copy in vpn.data next to the secret")
    if profile is None:
        if not fmt.profile_is_secret(get) or (with_secrets and flags == NM.SettingSecretFlags.NONE):
            found.append("no profile")
        return found
    if get(fmt.KEY_REMOTE) is None:
        found.append(f"no {fmt.KEY_REMOTE}")
    if ovpn.needs_user_pass(profile) != fmt.needs_user_pass(get):
        found.append(f"{fmt.flags_key(fmt.KEY_PASSWORD)} must be set exactly when the profile has auth-user-pass")
    if fmt.needs_user_pass(get) and fmt.secret_flags(get, fmt.KEY_CHALLENGE) != NM.SettingSecretFlags.NOT_SAVED:
        found.append(f"{fmt.flags_key(fmt.KEY_CHALLENGE)} must be 2 (one-time codes are never stored)")
    if (pki.has_pkcs12(profile) or pki.has_encrypted_key(profile)) and not fmt.needs_cert_pass(get):
        found.append(f"the private key needs a passphrase but there is no {fmt.flags_key(fmt.KEY_CERT_PASS)}")
    for name, args, inline in ovpn.directives(profile):
        if name == "auth-user-pass" and (args or inline):
            found.append("the profile carries credentials; they belong in the connection")
        elif name in FILE_DIRECTIVES and args and args[0] != "[inline]" \
                and not (name == "crl-verify" and args[1:2] == ["dir"]):
            found.append(f"{name} points to a file; files are inlined at import")
    return found
