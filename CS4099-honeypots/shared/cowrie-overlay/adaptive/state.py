"""
Per-IP memory, kept on disk so it survives container restarts.

Layout under [adaptive] state_path (default var/lib/cowrie/adaptive):
    <ip>/state.json       stage, fake processes, crontabs
    <ip>/files.pickle.gz  the IP's kept filesystem tree (written once keep_files is armed)

Delete the whole folder to reset the deployment. Only IPs that matched at
least one rule (or have kept files) get a folder.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import os
import pickle
import tempfile
import time
from typing import Any

from . import rules

FILES_NAME = "files.pickle.gz"


class IPState:
    """Everything remembered about one source IP."""

    def __init__(self, ip: str, data: dict[str, Any] | None = None) -> None:
        data = data or {}
        self.ip = ip
        self.stage: str = data.get("stage", rules.UNCLASSIFIED)
        if self.stage not in rules.STAGES:
            self.stage = rules.UNCLASSIFIED # unknown value in the file: start again at the bottom
        self.first_seen: float = data.get("first_seen", time.time())
        self.procs: list[dict[str, Any]] = data.get("procs", []) # fake processes: pid, user, command, started
        self.crontabs: dict[str, str] = data.get("crontabs", {}) # user name -> crontab text

    def armed(self) -> set[str]:
        """Cumulative arming: the actions of this stage and of every stage below it."""
        top = rules.STAGES.index(self.stage)
        armed: set[str] = set()
        for stage in rules.STAGES[: top + 1]:
            armed |= rules.STAGE_ACTIONS[stage]
        return armed

    def raise_stage(self, stage: str) -> bool:
        """Move up the ladder, never down. Returns True if the stage changed."""
        if rules.STAGES.index(stage) > rules.STAGES.index(self.stage):
            self.stage = stage
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "stage": self.stage,
            "first_seen": self.first_seen,
            "procs": self.procs,
            "crontabs": self.crontabs,
        }


class StateStore:
    """Loads and saves IPState objects and kept filesystem trees."""

    def __init__(self, root: str) -> None:
        self.root = root
        self._cache: dict[str, IPState] = {} # IP -> state, so each IP is read from disk once

    def _folder(self, ip: str) -> str | None:
        """The IP's folder, or None if `ip` is not a valid IP address."""
        try:
            clean = str(ipaddress.ip_address(ip))
        except ValueError:
            return None
        return os.path.join(self.root, clean.replace(":", "_")) # ":" (IPv6) is awkward in file names

    def get(self, ip: str | None) -> IPState | None:
        """The state for this IP, or None if the IP is missing or invalid."""
        if not ip:
            return None
        folder = self._folder(ip)
        if folder is None:
            return None
        if ip not in self._cache:
            data = None
            path = os.path.join(folder, "state.json")
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            except FileNotFoundError:
                pass # first visit
            except (OSError, ValueError):
                data = None # unreadable file: treat the IP as new rather than failing every command
            self._cache[ip] = IPState(ip, data)
        return self._cache[ip]

    def save(self, state: IPState) -> None:
        folder = self._folder(state.ip)
        if folder is None:
            return
        os.makedirs(folder, exist_ok=True)
        _atomic_write(os.path.join(folder, "state.json"), json.dumps(state.to_dict(), indent=1).encode("utf-8"))

    def load_tree(self, ip: str) -> list[Any] | None:
        """The IP's kept filesystem tree, or None if nothing was kept yet."""
        folder = self._folder(ip)
        if folder is None:
            return None
        path = os.path.join(folder, FILES_NAME)
        if not os.path.exists(path):
            return None
        with gzip.open(path, "rb") as f:
            return pickle.load(f) # safe here: only this code ever writes these files

    def save_tree(self, ip: str, tree: list[Any]) -> None:
        folder = self._folder(ip)
        if folder is None:
            return
        os.makedirs(folder, exist_ok=True)
        data = gzip.compress(pickle.dumps(tree, protocol=pickle.HIGHEST_PROTOCOL))
        _atomic_write(os.path.join(folder, FILES_NAME), data)


def _atomic_write(path: str, data: bytes) -> None:
    """Write to a temp file first and then swap it in, so a crash never leaves half a file."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
