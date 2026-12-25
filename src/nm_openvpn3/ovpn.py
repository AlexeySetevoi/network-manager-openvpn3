# SPDX-License-Identifier: GPL-2.0-or-later
"""Minimal inspection of OpenVPN profile text.

The profile stored in the NetworkManager connection is already normalized by
the import code: every file reference is inlined and inline credentials are
moved into the connection's username/password.
"""

import shlex
from itertools import takewhile


def _words(line):
    """Words of a line, up to a comment."""
    try:
        words = shlex.split(line)
    except ValueError:
        words = line.split()
    return list(takewhile(lambda w: not w.startswith(("#", ";")), words))


def directives(text):
    """Yield (name, args, inline) for every directive outside inline <tag> blocks.

    An inline block yields its tag with inline=True. Of a <connection> block
    only the remote counts, like in openvpn3 and in the import.
    """
    inline_tag = None
    in_connection = False
    for raw in text.split("\n"):
        line = raw.strip(" \t\r\f")
        if inline_tag is not None:
            if line == f"</{inline_tag}>":
                inline_tag = None
            continue
        words = _words(line)
        if not words:
            continue
        name = words[0]
        if in_connection:
            if line == "</connection>":
                in_connection = False
            elif name == "remote":
                yield name, words[1:], False
        elif len(words) == 1 and len(name) > 2 and name[0] == "<" and name[1] != "/" and name[-1] == ">":
            if name == "<connection>":
                in_connection = True
            else:
                inline_tag = name[1:-1]
                yield inline_tag, [], True
        else:
            yield name, words[1:], False


def needs_user_pass(text):
    return any(name == "auth-user-pass" for name, _, _ in directives(text))


def first_remote(text):
    """Host of the first remote, or None."""
    for name, args, _ in directives(text):
        if name == "remote" and args:
            return args[0]
    return None
