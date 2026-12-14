"""
Glue between Cowrie and the adaptive code.

A hook is one call placed inside a stock Cowrie file at a key moment (a
channel opens, a command is about to run, a channel closes...). The edited
files are in shared/cowrie-overlay/shell and shared/cowrie-overlay/insults;
search them for "ADAPTIVE". Every public function here is wrapped in @safe:
if it raises, the error is logged and Cowrie carries on with its stock
behaviour.

Nothing here ever runs an attacker's file. "Fake exec" reads the first 64
bytes of the file (the ELF header) and edits the emulated process table.

Where each hook is called from:
    shell/server.py       initFileSystem   -> on_fs_init
    shell/protocol.py     connectionMade   -> on_shell_start
    shell/honeypot.py     _run_expanded    -> on_command
    shell/protocol.py     getCommand       -> wrap_command
    shell/protocol.py     scriptcmd        -> try_fake_exec
    shell/pipe.py         redirect writes  -> private_backing
    insults/insults.py    connectionLost   -> on_channel_closing
    shell/filetransfer.py CowrieSFTPFile   -> on_sftp_upload, sftp_final_path, on_sftp_closed
"""

from __future__ import annotations

import functools
import hashlib
import math
import os
import random
import re
import shutil
import time
from collections.abc import Callable
from typing import Any

from twisted.logger import Logger

from cowrie.core.artifact import temp_download_path
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import read_data_bytes
from cowrie.shell import honeyfs
from cowrie.shell.fs import A_CONTENTS, A_MODE, A_REALFILE, A_SIZE, A_TYPE, T_DIR, T_FILE

from . import classifier, rules
from .state import IPState, StateStore

_log = Logger()


# ---------------------------------------------------------------- settings ---

class Settings:
    """The [adaptive] section of cowrie.cfg, read once."""

    def __init__(self) -> None:
        mode = CowrieConfig.get("adaptive", "mode", fallback="off").strip().lower()
        if mode not in ("off", "observe", "adaptive"):
            _log.warn("[adaptive] mode {mode!r} is not off/observe/adaptive, using off", mode=mode)
            mode = "off"
        self.mode: str = mode
        honeypot_state = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
        self.state_path: str = CowrieConfig.get(
            "adaptive", "state_path", fallback=os.path.join(honeypot_state, "adaptive")
        )
        self.download_path: str = CowrieConfig.get("honeypot", "download_path", fallback=".")
        # scp saves uploads in download_path_uniq, which is download_path unless set
        self.artifact_dirs: set[str] = {
            os.path.normpath(self.download_path),
            os.path.normpath(CowrieConfig.get("honeypot", "download_path_uniq", fallback=self.download_path)),
        }
        self.exec_delay = self._range("exec_delay_min", "exec_delay_max", 0.2, 1.0)
        self.miner_delay = self._range("miner_delay_min", "miner_delay_max", 1.0, 3.0)

    @staticmethod
    def _range(low_key: str, high_key: str, low: float, high: float) -> tuple[float, float]:
        try:
            a = CowrieConfig.getfloat("adaptive", low_key, fallback=low)
            b = CowrieConfig.getfloat("adaptive", high_key, fallback=high)
        except ValueError:
            _log.warn("[adaptive] {low_key}/{high_key} are not numbers, using defaults", low_key=low_key, high_key=high_key)
            a, b = low, high
        return (min(a, b), max(a, b)) # tolerate min and max written the wrong way round


@functools.cache
def settings() -> Settings:
    return Settings()


@functools.cache
def store() -> StateStore:
    return StateStore(settings().state_path)


# ------------------------------------------------------------ safe fallback ---

def safe(default: Any = None, return_arg: int | None = None) -> Callable:
    """Decorator: if the hook raises, log it and return `default` (or the
    argument at position `return_arg`) so Cowrie answers normally."""

    def wrap(func: Callable) -> Callable:
        @functools.wraps(func)
        def inner(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as e:
                _log.failure("adaptive hook {hook} failed, using stock behaviour", hook=func.__name__)
                if args:
                    _emit(args[0], "cowrie.adaptive.error", "adaptive hook %(hook)s failed", hook=func.__name__, error=repr(e))
                if return_arg is not None and len(args) > return_arg:
                    return args[return_arg]
                return default

        return inner

    return wrap


# ------------------------------------------------------------ small helpers ---

def _events_of(obj: Any) -> Any:
    """The session's event emitter, found on a protocol, a shell/command (via
    .protocol) or the SFTP server (via .fs). None if there is none."""
    for owner in (obj, getattr(obj, "protocol", None), getattr(obj, "fs", None)):
        events = getattr(owner, "events", None)
        if events is not None:
            return events
    return None


def _emit(obj: Any, eventid: str, fmt: str, **fields: Any) -> None:
    """Send an event to Cowrie's outputs (cowrie.json etc.). Never raises."""
    try:
        events = _events_of(obj)
        if events is not None:
            events.dispatch(eventid, fmt, mode=settings().mode, **fields)
    except Exception:
        _log.failure("adaptive could not log {eventid}", eventid=eventid)


def _server_of(obj: Any) -> Any:
    """The CowrieServer (it holds src_ip, arch and the ps list). Works for a
    protocol (.user.server), a shell or command (.protocol.user.server) and the
    SFTP server (.avatar.server)."""
    for owner in (obj, getattr(obj, "protocol", None)):
        server = getattr(getattr(owner, "user", None), "server", None)
        if server is not None:
            return server
    return getattr(getattr(obj, "avatar", None), "server", None)


def _context(obj: Any) -> tuple[Any, IPState | None]:
    """(server, the attacker IP's state). The state is None when the IP is unknown."""
    server = _server_of(obj)
    return server, store().get(getattr(server, "src_ip", None))


def _response_actions(state: IPState | None) -> set[str]:
    """The actions that may change what the attacker sees. Always empty in observe mode."""
    if state is None or settings().mode != "adaptive":
        return set()
    return state.armed()


def _in_download_path(path: str | None) -> bool:
    """True if `path` is inside the folder(s) where Cowrie saves captured files."""
    if not path:
        return False
    return os.path.dirname(os.path.normpath(path)) in settings().artifact_dirs


def _is_dropped(fs: Any, path: str) -> bool:
    """True if this regular file was put there by the attacker: it is not in the
    persona's base filesystem (fs.pickle), or Cowrie saved its contents in
    download_path (wget, curl, tftp, ftpget, scp, sftp and > redirects all do)."""
    node = fs.getfile(path)
    if node is None or node[A_TYPE] != T_FILE:
        return False
    if _in_download_path(node[A_REALFILE]):
        return True
    return honeyfs._find(honeyfs.get_tree(), path) is None # Cowrie's own lookup in the shared base tree


def _run_target(protocol: Any, cwd: str, words: list[str], environ: dict[str, str]) -> str | None:
    """The file this (unwrapped) command would run, if any: './x', '/tmp/x',
    'sh x', '. x', or a PATH lookup that finds a file. Same order as
    protocol.getCommand: Cowrie built-ins win over files."""
    if not words:
        return None
    fs = protocol.fs
    first = words[0]
    if classifier.program_name(first) in classifier.SHELLS or first in (".", "source"):
        if "-c" in words[1:]:
            return None # "sh -c '...'" runs text; those commands are classified on their own
        operands = [w for w in words[1:] if not w.startswith("-")]
        return fs.resolve_path(operands[0], cwd) if operands else None
    if first in protocol.commands:
        return None # a Cowrie built-in, not a file
    if "/" in first:
        return fs.resolve_path(first, cwd)
    for folder in environ.get("PATH", "").split(":"):
        if folder:
            candidate = f"{fs.resolve_path(folder, cwd)}/{first}"
            if fs.isfile(candidate):
                return candidate
    return None


def _record(obj: Any, state: IPState, matches: list[classifier.Match], text: str, writes: list[str]) -> None:
    """Log the matches and move the IP up the ladder. With no matches the
    classifier is unsure, so nothing is logged and nothing changes."""
    if not matches:
        return
    before = state.stage
    command_stage = classifier.highest_stage(matches)
    if command_stage is not None and state.raise_stage(command_stage):
        store().save(state)
    _emit(
        obj,
        "cowrie.adaptive.classify",
        "adaptive classify %(techniques)s, stage %(stage_before)s -> %(stage)s",
        input=text,
        writes=writes,
        rules=[m.rule_id for m in matches],
        techniques=sorted({m.technique for m in matches}),
        command_stage=command_stage,
        stage_before=before,
        stage=state.stage,
        armed=sorted(_response_actions(state)),
    )


# ----------------------------------------------------- fake processes / load ---

def _start_text(started: float) -> str:
    """ps START column: '14:05' if started today, else 'Dec13'."""
    if time.strftime("%Y%m%d", time.localtime(started)) == time.strftime("%Y%m%d"):
        return time.strftime("%H:%M", time.localtime(started))
    return time.strftime("%b%d", time.localtime(started))


def _ps_row(proc: dict[str, Any]) -> dict[str, Any]:
    """One row for Cowrie's ps, with the same keys as data/cmdoutput.json.
    Values are derived from the PID so a process looks the same every time."""
    pid = proc["pid"]
    cpu_minutes = max(0.0, time.time() - proc["started"]) / 60 * 0.98 # about one busy core
    return {
        "USER": proc["user"],
        "PID": pid,
        "CPU": 98.0 + (pid % 20) / 10, # 98.0 to 99.9
        "MEM": 0.4 + (pid % 7) / 10,
        "VSZ": 300_000_000 + (pid % 100) * 1_048_576, # bytes, like the stock rows
        "RSS": 6_000_000 + (pid % 50) * 65_536,
        "TTY": "pts/0", # stock ps hides other TTYs unless "a"/"x" is given (e.g. ps -ef)
        "STAT": "Rl",
        "START": _start_text(proc["started"]),
        "TIME": round(cpu_minutes, 2), # stock rows also use a number here
        "COMMAND": proc["command"],
    }


def load_average(state: IPState) -> tuple[float, float, float]:
    """Each fake process adds up to 1.0, rising the way Linux load averages do
    (1, 5 and 15 minute time constants), so the numbers climb over time."""
    now = time.time()
    loads = [0.0, 0.0, 0.0]
    for proc in state.procs:
        age = max(0.0, now - proc["started"])
        for i, minutes in enumerate((1, 5, 15)):
            loads[i] += 1 - math.exp(-age / (minutes * 60))
    return loads[0], loads[1], loads[2]


def _loadavg_file(state: IPState) -> bytes:
    """Contents for /proc/loadavg: 'l1 l5 l15 running/total last_pid'."""
    l1, l5, l15 = load_average(state)
    running = 1 + len(state.procs) # the shell plus the fake processes
    last_pid = max([p["pid"] for p in state.procs] or [1])
    return f"{l1:.2f} {l5:.2f} {l15:.2f} {running}/{110 + len(state.procs)} {last_pid}\n".encode()


def _install_loadavg(fs: Any, state: IPState) -> None:
    """Make /proc/loadavg live. Uses Cowrie's generated_files hook (the same one
    protocol.py uses for /proc/uptime); it only applies if the file exists in fs.pickle."""
    fs.generated_files["/proc/loadavg"] = lambda: _loadavg_file(state)


def _free_pid(state: IPState, server: Any) -> int:
    used = {p["pid"] for p in state.procs} | {row.get("PID") for row in (server.process or [])}
    while True:
        pid = random.randint(2000, 32000)
        if pid not in used:
            return pid


# ===================================================================== hooks ===

@safe()
def on_fs_init(server: Any) -> None:
    """shell/server.py initFileSystem: this channel just got a fresh filesystem.
    Give a returning IP back its kept files (keep_files) and fake processes (fake_procs)."""
    server.adaptive_files_restored = False
    if settings().mode != "adaptive":
        return
    state = store().get(getattr(server, "src_ip", None))
    if state is None:
        return
    armed = state.armed()
    if "keep_files" in armed:
        tree = store().load_tree(state.ip)
        if tree is not None:
            server.fs.fs = tree # use the kept tree instead of the shared base tree
            server.fs._private_fs = True # it is already private: Cowrie must not copy it again
            server.adaptive_files_restored = True
    if "fake_procs" in armed and isinstance(server.process, list):
        server.process.extend(_ps_row(proc) for proc in state.procs)


@safe()
def on_shell_start(protocol: Any) -> None:
    """shell/protocol.py connectionMade: log what this channel starts with and,
    if fake processes are running, make /proc/loadavg show their load."""
    if settings().mode == "off":
        return
    server, state = _context(protocol)
    if state is None:
        return
    armed = _response_actions(state)
    running = len(state.procs) if "fake_procs" in armed else 0
    _emit(
        protocol,
        "cowrie.adaptive.channel",
        "adaptive channel starts at stage %(stage)s",
        stage=state.stage,
        armed=sorted(armed),
        files_restored=bool(getattr(server, "adaptive_files_restored", False)),
        fake_procs=running,
    )
    if running:
        _install_loadavg(protocol.fs, state)


@safe()
def on_command(shell: Any, args: list[str], redirects: list[dict[str, Any]], environ: dict[str, str]) -> None:
    """shell/honeypot.py _run_expanded: classify one simple command before it
    runs. Arming happens here, so this same command can already get the
    adaptive response."""
    if settings().mode == "off":
        return
    _server, state = _context(shell)
    if state is None:
        return
    words = classifier.unwrap(args)
    target = _run_target(shell.protocol, shell.cwd, words, environ)
    dropped = target is not None and _is_dropped(shell.protocol.fs, target)
    matches = classifier.classify(words, redirects, runs_dropped_file=dropped)
    _record(shell, state, matches, " ".join(args), classifier.files_written(words, redirects))


@safe(return_arg=2)
def wrap_command(protocol: Any, cmd: str, cmdclass: Any) -> Any:
    """shell/protocol.py getCommand: Cowrie has found `cmdclass` for `cmd`.
    Return the adaptive version if an armed action changes this command,
    otherwise `cmdclass` itself (stock behaviour)."""
    if cmdclass is None or not isinstance(cmdclass, type) or settings().mode != "adaptive":
        return cmdclass
    _server, state = _context(protocol)
    armed = _response_actions(state)
    if not armed:
        return cmdclass
    from . import commands # imported here, not at the top: commands.py imports Cowrie command modules, which import the shell
    return commands.pick(cmd, cmdclass, armed, state)


@safe()
def try_fake_exec(command: Any, path: str, argv0: str, args: list[str], use_delay: bool = True) -> float | None:
    """shell/protocol.py scriptcmd and the adaptive nohup: if fake_exec is armed
    and `path` is a dropped, executable ELF for the persona's architecture,
    "start" it and return the delay before it exits 0. None = stock behaviour.
    use_delay=False is for nohup, which returns at once."""
    if settings().mode != "adaptive":
        return None
    server, state = _context(command)
    armed = _response_actions(state)
    if state is None or "fake_exec" not in armed:
        return None
    fs = command.protocol.fs
    node = fs.getfile(path)
    if node is None or node[A_TYPE] != T_FILE:
        return None
    if not node[A_MODE] & 0o111:
        return None # no execute bit (wget/curl/tftp files are 0644 until chmod +x): stock answer
    if not _is_dropped(fs, path):
        return None # only files the attacker brought
    if not _elf_matches_persona(fs, node, path, server.arch):
        return None # scripts, other architectures, junk: stock answer

    while args and args[-1] == "&":
        args = args[:-1] # Cowrie keeps a trailing & as a plain word
    command_line = " ".join([argv0, *args])
    pid = None
    if "fake_procs" in armed:
        pid = _start_fake_process(command, state, server, command_line)
    delay = 0.0
    if use_delay and "delay" in armed:
        low, high = settings().miner_delay if classifier.looks_like_miner(command_line) else settings().exec_delay
        delay = random.uniform(low, high)
    _emit(
        command,
        "cowrie.adaptive.action",
        "adaptive fake_exec %(path)s",
        action="fake_exec",
        path=path,
        input=command_line,
        pid=pid,
        delay=round(delay, 3),
        arch=server.arch,
    )
    return delay


def _elf_matches_persona(fs: Any, node: list[Any], path: str, arch: str) -> bool:
    """Compare the file's first 64 bytes with Cowrie's sample binary for the
    persona's arch (data/arch/<arch>): same ELF class (32/64-bit, byte 4),
    byte order (byte 5) and machine type (bytes 18-19)."""
    if node[A_REALFILE]:
        with open(node[A_REALFILE], "rb") as f:
            header = f.read(64) # only the header, never the whole file
    else:
        header = fs.file_contents(path)[:64] # no real copy (e.g. extracted by tar): Cowrie's own stand-in bytes
    reference = read_data_bytes("arch", arch)[:64]
    if len(header) < 20 or not header.startswith(b"\x7fELF"):
        return False
    return header[4] == reference[4] and header[5] == reference[5] and header[18:20] == reference[18:20]


def _start_fake_process(command: Any, state: IPState, server: Any, command_line: str) -> int:
    """Add a fake process to the IP's state, this channel's ps list and /proc/loadavg."""
    proc = {
        "pid": _free_pid(state, server),
        "user": command.user["username"],
        "command": command_line,
        "started": time.time(),
    }
    state.procs.append(proc)
    store().save(state)
    if isinstance(server.process, list):
        server.process.append(_ps_row(proc))
    _install_loadavg(command.protocol.fs, state)
    return int(proc["pid"])


@safe()
def on_channel_closing(protocol: Any, redir_files: Any) -> None:
    """insults/insults.py connectionLost, before Cowrie renames this channel's
    redirect files ("> file") to their sha256. If keep_files is armed, point
    the tree at those final names and save it for the IP's next channel."""
    if protocol is None or settings().mode != "adaptive":
        return
    fs = getattr(protocol, "fs", None)
    _server, state = _context(protocol)
    if fs is None or state is None or "keep_files" not in _response_actions(state):
        return
    if not fs._private_fs:
        return # this channel never changed its files: nothing new to keep
    final = {real: _final_path(real, empty_is_deleted=True) for real, _virtual in redir_files}
    _repoint(fs.fs, final)
    store().save_tree(state.ip, fs.fs)
    _emit(protocol, "cowrie.adaptive.action", "adaptive keep_files saved", action="keep_files")


def _final_path(temp_path: str | None, empty_is_deleted: bool) -> str | None:
    """Where Cowrie will move a finished temp file: download_path/<sha256 of its
    contents>. Cowrie deletes empty redirect files, so for those it is None."""
    if not temp_path or not os.path.exists(temp_path):
        return temp_path # unknown or already moved: leave it as it is
    with open(temp_path, "rb") as f:
        data = f.read()
    if not data and empty_is_deleted:
        return None
    return os.path.join(settings().download_path, hashlib.sha256(data).hexdigest())


def _repoint(tree: list[Any], final: dict[str, str | None]) -> None:
    """Every file whose real copy is a temp file in `final` gets its new location.
    The whole tree is walked because cp can give two files the same real copy."""
    if not final:
        return
    stack = [tree]
    while stack:
        node = stack.pop()
        if node[A_TYPE] == T_DIR and isinstance(node[A_CONTENTS], list):
            stack.extend(node[A_CONTENTS])
        elif node[A_TYPE] == T_FILE and node[A_REALFILE] in final:
            new_path = final[node[A_REALFILE]]
            if new_path is None: # Cowrie deletes empty redirect files: keep it as an empty file
                node[A_REALFILE] = None
                node[A_CONTENTS] = b""
                node[A_SIZE] = 0
            else:
                node[A_REALFILE] = new_path


def _is_artifact(path: str | None) -> bool:
    """True for Cowrie's saved copies: download_path/<64 hex characters (sha256)>."""
    return _in_download_path(path) and bool(re.fullmatch(r"[0-9a-f]{64}", os.path.basename(str(path))))


@safe()
def private_backing(node: list[Any], append: bool) -> str | None:
    """shell/pipe.py: a redirect ("> f" or ">> f") is about to write into the
    file's existing real copy. If that copy is a saved artifact
    (download_path/<sha256>), give the file a private temp copy to write to,
    so the artifact (and any other IP's kept file that uses it) never changes.
    Returns the path to write to, or None for stock behaviour."""
    if settings().mode != "adaptive":
        return None
    current = node[A_REALFILE]
    if not _is_artifact(current):
        return None
    private = temp_download_path("redir") # the same kind of name Cowrie gives its own redirect files
    if append:
        shutil.copyfile(current, private) # ">>" keeps the old contents
    else:
        open(private, "wb").close() # ">" starts from empty anyway
    node[A_REALFILE] = private
    return private


@safe()
def on_sftp_upload(sftp_server: Any, filename: str) -> None:
    """shell/filetransfer.py: an SFTP client opened a file for writing (T1105)."""
    if settings().mode == "off":
        return
    _server, state = _context(sftp_server)
    if state is None:
        return
    match = classifier.Match("sftp-upload", "T1105", rules.DOWNLOAD)
    _record(sftp_server, state, [match], f"sftp put {filename}", [filename])


@safe()
def sftp_final_path(sftp_server: Any, fd: Any) -> str | None:
    """shell/filetransfer.py close(), before Cowrie moves the upload: work out where it will go."""
    if settings().mode != "adaptive":
        return None
    return _final_path(sftp_server.fs.tempfiles.get(fd), empty_is_deleted=False)


@safe()
def on_sftp_closed(sftp_server: Any, filename: str, final_path: str | None) -> None:
    """shell/filetransfer.py close(), after Cowrie moved the upload. Stock Cowrie
    leaves the file pointing at the moved temp file, so point it at the final
    copy, then save the IP's files if keep_files is armed."""
    if settings().mode != "adaptive" or not final_path:
        return
    fs = sftp_server.fs
    node = fs.getfile(filename)
    if node is not None and node[A_TYPE] == T_FILE:
        node[A_REALFILE] = final_path
    _server, state = _context(sftp_server)
    if state is not None and "keep_files" in _response_actions(state):
        store().save_tree(state.ip, fs.fs)
        _emit(sftp_server, "cowrie.adaptive.action", "adaptive keep_files saved", action="keep_files")


# ------------------------------------------------- used by adaptive commands ---

@safe()
def resolve_run_target(command: Any, words: list[str]) -> str | None:
    """The file a command such as nohup would run (see _run_target)."""
    return _run_target(command.protocol, command.cwd, classifier.unwrap(words), command.environ)


@safe()
def load_average_text(command: Any) -> str | None:
    """'0.93, 0.31, 0.11' while fake processes run, else None (stock output)."""
    _server, state = _context(command)
    if state is None or not state.procs or "fake_procs" not in _response_actions(state):
        return None
    return "{:.2f}, {:.2f}, {:.2f}".format(*load_average(state))


@safe(default=[])
def remove_fake_procs(command: Any, should_stop: Callable[[dict[str, Any]], bool]) -> list[int]:
    """kill/pkill/killall: remove the fake processes `should_stop` picks. Returns their PIDs."""
    server, state = _context(command)
    if state is None:
        return []
    stopped = [p for p in state.procs if should_stop(p)]
    if not stopped:
        return []
    pids = {p["pid"] for p in stopped}
    state.procs = [p for p in state.procs if p["pid"] not in pids]
    store().save(state)
    if isinstance(server.process, list):
        server.process[:] = [row for row in server.process if row.get("PID") not in pids]
    if not state.procs:
        command.protocol.fs.generated_files.pop("/proc/loadavg", None) # back to the stock file
    _emit(command, "cowrie.adaptive.action", "adaptive kill %(pids)s", action="kill", pids=sorted(pids))
    return sorted(pids)


@safe()
def get_crontab(command: Any, user: str) -> str | None:
    """keep_cron: the crontab this IP installed for `user`, or None."""
    _server, state = _context(command)
    if state is None:
        return None
    _emit(command, "cowrie.adaptive.action", "adaptive crontab list", action="keep_cron", operation="list", user=user)
    return state.crontabs.get(user)


@safe(default=False)
def set_crontab(command: Any, user: str, text: str) -> bool:
    """keep_cron: remember `text` as `user`'s crontab for this IP."""
    _server, state = _context(command)
    if state is None:
        return False
    state.crontabs[user] = text
    store().save(state)
    _emit(command, "cowrie.adaptive.action", "adaptive crontab install", action="keep_cron", operation="install", user=user, crontab=text)
    return True


@safe(default=False)
def remove_crontab(command: Any, user: str) -> bool:
    """keep_cron: forget `user`'s crontab. Returns False if there was none."""
    _server, state = _context(command)
    if state is None or user not in state.crontabs:
        return False
    del state.crontabs[user]
    store().save(state)
    _emit(command, "cowrie.adaptive.action", "adaptive crontab remove", action="keep_cron", operation="remove", user=user)
    return True
