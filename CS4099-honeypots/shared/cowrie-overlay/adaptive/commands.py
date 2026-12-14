"""
Adaptive versions of a few Cowrie commands.

hooks.wrap_command() hands these out only when the matching action is armed
for the attacker's IP. In every other case Cowrie's stock command runs. Each
one also falls back to the stock command when it has nothing adaptive to do.

    uptime, w          fake_procs: show the fake load average
    kill/pkill/killall fake_procs: stop fake processes
    crontab            keep_cron:  remember the crontab for this IP
    nohup              fake_exec:  "start" a dropped binary (stock nohup never runs anything)
"""

from __future__ import annotations

import getopt
import posixpath
import re
import time
from collections.abc import Callable
from typing import Any

from cowrie.commands.base import Command_w
from cowrie.commands.crontab import Command_crontab
from cowrie.commands.nohup import Command_nohup
from cowrie.commands.uptime import Command_uptime
from cowrie.core import utils
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

from . import classifier, hooks

KILL_NAMES = frozenset({"kill", "pkill", "killall"})


def pick(cmd: str, stock: type, armed: set[str], state: Any) -> type:
    """Choose the command class to run. `stock` is what Cowrie found for `cmd`."""
    name = posixpath.basename(cmd)
    attacker_file = stock.__name__ == "Command_scriptcmd" # e.g. a dropped "./pkill": leave it to stock
    if "fake_procs" in armed and state.procs:
        if issubclass(stock, Command_uptime):
            return Command_uptime_adaptive
        if issubclass(stock, Command_w):
            return Command_w_adaptive
        if name in KILL_NAMES and not attacker_file:
            return kill_command(name, stock)
    if "keep_cron" in armed and issubclass(stock, Command_crontab):
        return Command_crontab_adaptive
    if "fake_exec" in armed and issubclass(stock, Command_nohup):
        return Command_nohup_adaptive
    return stock


# ---------------------------------------------------------------- uptime, w ---

class Command_uptime_adaptive(Command_uptime):
    """uptime with the fake load average. Same line as commands/uptime.py."""

    def call(self) -> None:
        load = hooks.load_average_text(self)
        if load is None:
            super().call() # nothing running: stock output
            return
        self.write(
            "{}  up {},  1 user,  load average: {}\n".format(
                time.strftime("%H:%M:%S"), utils.uptime(self.protocol.uptime()), load
            )
        )


class Command_w_adaptive(Command_w):
    """w with the fake load average. Same three lines as Command_w in commands/base.py."""

    def call(self) -> None:
        load = hooks.load_average_text(self)
        if load is None:
            super().call() # nothing running: stock output
            return
        self.write(
            f" {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},  1 user,  load average: {load}\n"
        )
        self.write(
            "USER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        )
        self.write(
            f"{self.user['username']:8s} pts/0    {self.protocol.clientIP[:17].ljust(17)} {time.strftime('%H:%M', time.localtime(self.protocol.logintime))}    0.00s  0.00s  0.00s w\n"
        )


# ------------------------------------------------------- kill, pkill, killall ---

def _operands(args: list[str], takes_value: frozenset[str]) -> list[str]:
    """The non-option words, skipping the value after options such as "-u root"."""
    operands, skip_next = [], False
    for arg in args:
        if skip_next:
            skip_next = False
        elif arg in takes_value:
            skip_next = True
        elif not arg.startswith("-"):
            operands.append(arg)
    return operands


def _process_name(proc: dict[str, Any]) -> str:
    """What pkill/killall match against: the program name, cut to 15 characters like Linux does."""
    words = proc["command"].split()
    return posixpath.basename(words[0])[:15] if words else ""


def _matcher(name: str, args: list[str]) -> Callable[[dict[str, Any]], bool]:
    """Which fake processes this kill/pkill/killall would stop."""
    if name == "kill":
        if "-0" in args:
            return lambda proc: False # signal 0 only checks that the process exists
        pids = {int(a) for a in _operands(args, frozenset({"-s", "-n"})) if a.isdigit()}
        return lambda proc: proc["pid"] in pids
    operands = _operands(args, frozenset({"-u", "-U", "-g", "-G", "-P", "-s", "-t", "--signal"}))
    if not operands:
        return lambda proc: False
    if name == "killall":
        wanted = {n[:15] for n in operands}
        return lambda proc: _process_name(proc) in wanted
    try:
        pattern = re.compile(operands[0]) # pkill takes a regex
    except re.error:
        return lambda proc: False
    full = "-f" in args # pkill -f matches the whole command line
    return lambda proc: bool(pattern.search(proc["command"] if full else _process_name(proc)))


def kill_command(name: str, stock: type) -> type:
    """Build a kill/pkill/killall class that stops matching fake processes and
    otherwise hands over to `stock` (Cowrie's own answer, exactly)."""

    class Command_kill_adaptive(HoneyPotCommand):
        def start(self) -> None:
            if hooks.remove_fake_procs(self, _matcher(name, self.args)):
                self.exit(0) # real kill/pkill/killall print nothing on success
            else:
                self.exec_command(self.pp, stock, *self.args) # not one of ours: stock answer

    return Command_kill_adaptive


# -------------------------------------------------------------------- crontab ---

class Command_crontab_adaptive(Command_crontab):
    """crontab that remembers what was installed for this IP (keep_cron).
    Anything it does not handle goes to the stock crontab."""

    consumes_stdin = True # "... | crontab -" hands the crontab over on stdin

    def start(self) -> None:
        self.lines: list[str] | None = None # set to a list while reading a crontab typed by hand
        try:
            opts, operands = getopt.getopt(self.args, "u:elri")
        except getopt.GetoptError:
            super().start() # stock prints the usage error
            return
        flags = {opt for opt, _value in opts}
        self.cron_user = next(
            (value for opt, value in opts if opt == "-u"), self.protocol.user.avatar.username
        )

        if "-e" in flags or "-i" in flags:
            super().start()
        elif "-l" in flags:
            text = hooks.get_crontab(self, self.cron_user)
            if text:
                self.write(text if text.endswith("\n") else text + "\n")
                self.exit(0)
            else:
                self.errorWrite(f"no crontab for {self.cron_user}\n") # real crontab: stderr, exit 1
                self.exit(1)
        elif "-r" in flags:
            if hooks.remove_crontab(self, self.cron_user):
                self.exit(0)
            else:
                self.errorWrite(f"no crontab for {self.cron_user}\n")
                self.exit(1)
        elif operands and operands[0] != "-":
            self._install_from_file(operands[0])
        elif self.input_data is not None:
            self._install(self.input_data.decode("utf-8", errors="replace")) # piped in
        else:
            self.lines = [] # typed by hand: collect lines until Ctrl-D

    def _install_from_file(self, operand: str) -> None:
        path = self.fs.resolve_path(operand, self.cwd)
        try:
            data = self.fs.file_contents(path)
        except (FileNotFound, IsADirectoryError, OSError):
            super().start() # unreadable file: stock behaviour
            return
        self._install(data.decode("utf-8", errors="replace"))

    def _install(self, text: str) -> None:
        # Stock "crontab -l" prints "no crontab for X" on stdout, so
        # "(crontab -l; echo job) | crontab -" pipes that line in. The real
        # message goes to stderr, so drop it before saving.
        lines = [line for line in text.splitlines() if not re.fullmatch(r"no crontab for \S+", line.strip())]
        hooks.set_crontab(self, self.cron_user, "\n".join(lines) + ("\n" if lines else ""))
        self.exit(0) # silent success, as real crontab (and stock Cowrie) answer an install

    def lineReceived(self, line: str) -> None:
        super().lineReceived(line) # stock: log the line as cowrie.command.input (realm crontab)
        if self.lines is not None:
            self.lines.append(line)

    def eofReceived(self) -> None:
        if self.lines is None:
            super().eofReceived() # not reading a crontab: stock just exits
            return
        text = "\n".join(self.lines)
        raw = getattr(self.protocol, "input_data", b"") # exec channel ("ssh host crontab - < f"): stdin arrives here, not line by line
        if not text and isinstance(raw, bytes) and raw:
            text = raw.decode("utf-8", errors="replace")
        self._install(text)


# ---------------------------------------------------------------------- nohup ---

class Command_nohup_adaptive(Command_nohup):
    """nohup that also "starts" a dropped binary when fake_exec is armed.
    Stock nohup prints its message and never runs the command."""

    def call(self) -> None:
        super().call() # stock message and nohup.out
        if self.exit_code != 0 or not self.args:
            return # "missing operand" and similar: stock only
        words = classifier.unwrap([w for w in self.args if w != "&"]) # "nohup sudo ./x &" runs ./x
        target = hooks.resolve_run_target(self, words)
        if target is not None:
            # no delay: nohup returns at once, as with "nohup ./x &"
            hooks.try_fake_exec(self, target, words[0], words[1:], use_delay=False)
