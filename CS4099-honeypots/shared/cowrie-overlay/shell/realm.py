# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ADAPTIVE: copy of Cowrie 3.1.2 src/cowrie/shell/realm.py. Every change sits between
# "ADAPTIVE START" and "ADAPTIVE END" (or ends with "# ADAPTIVE"); any stock
# line it replaced is kept as a comment after "ORIGINAL:".

from __future__ import annotations

from twisted.conch.interfaces import IConchUser
from twisted.conch.telnet import ITelnetProtocol
from twisted.cred.portal import IRealm
from zope.interface import implementer

from cowrie.shell import avatar as shellavatar
from cowrie.shell import server as shellserver
from cowrie.telnet import session


@implementer(IRealm)
class HoneyPotRealm:
    def __init__(self) -> None:
        pass

    def requestAvatar(self, avatarId, _mind, *interfaces):
        user: IConchUser
        # ADAPTIVE START: Cowrie's SSH logins (none, password, keyboard-interactive)
        # and Telnet login pass the client IP as `_mind`. Keep it on the server so
        # the hooks know whose state to use. It is set before the user object is
        # created because Telnet builds the filesystem inside its constructor.
        src_ip = _mind if isinstance(_mind, str) else None
        # ADAPTIVE END
        if IConchUser in interfaces:
            serv = shellserver.CowrieServer(self)
            serv.src_ip = src_ip # ADAPTIVE
            user = shellavatar.CowrieUser(avatarId, serv)
            return interfaces[0], user, user.logout
        if ITelnetProtocol in interfaces:
            serv = shellserver.CowrieServer(self)
            serv.src_ip = src_ip # ADAPTIVE
            user = session.HoneyPotTelnetSession(avatarId, serv)
            return interfaces[0], user, user.logout
        raise NotImplementedError
