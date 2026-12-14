# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ADAPTIVE: copy of Cowrie 3.1.2 src/cowrie/shell/server.py. Every change sits between
# "ADAPTIVE START" and "ADAPTIVE END" (or ends with "# ADAPTIVE"); any stock
# line it replaced is kept as a comment after "ORIGINAL:".


from __future__ import annotations

import configparser
import json
import random
from typing import TYPE_CHECKING

from twisted.logger import Logger

from cowrie.adaptive import hooks as adaptive_hooks # ADAPTIVE
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import open_data_binary
from cowrie.shell import fs

if TYPE_CHECKING:
    from twisted.cred.portal import IRealm


class CowrieServer:
    """
    In traditional Kippo each connection gets its own simulated machine.
    This is not always ideal, sometimes two connections come from the same
    source IP address. we want to give them the same environment as well.
    So files uploaded through SFTP are visible in the SSH session.
    This class represents a 'virtual server' that can be shared between
    multiple Cowrie connections
    """

    _log = Logger()

    def __init__(self, realm: IRealm) -> None:
        self.fs: fs.HoneyPotFilesystem | None = None
        self.process = None
        self.hostname: str = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
        self.src_ip: str | None = None # ADAPTIVE: client IP, filled in by shell/realm.py at login
        try:
            arches = [
                arch.strip()
                for arch in CowrieConfig.get(
                    "shell", "arch", fallback="linux-x64-lsb"
                ).split(",")
            ]
            self.arch = random.choice(arches)
        except configparser.Error:
            self.arch = "linux-x64-lsb"

        self._log.info(
            "Initialized emulated server as architecture: {arch}", arch=self.arch
        )

    def initFileSystem(self, home: str) -> None:
        """
        Do this so we can trigger it later. Not all sessions need file system
        """
        self.fs = fs.HoneyPotFilesystem(self.arch, home)

        processes = CowrieConfig.get("shell", "processes", fallback=None)
        try:
            if processes:
                with open(processes, encoding="utf-8") as f:
                    cmdoutput = json.load(f)
            else:
                with open_data_binary("cmdoutput.json") as f:
                    cmdoutput = json.load(f)
            self.process = cmdoutput["command"]["ps"]
        except (FileNotFoundError, KeyError, json.JSONDecodeError) as e:
            self._log.info("Could not load process list {error!r}", error=e)
            self.process = None

        # ADAPTIVE START: every shell, exec and SFTP channel comes through here
        # and gets a fresh filesystem. A returning IP with keep_files armed gets
        # its kept files back, and one with fake_procs armed its fake processes.
        adaptive_hooks.on_fs_init(self)
        # ADAPTIVE END
