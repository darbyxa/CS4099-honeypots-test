"""
The lightweight classifier: one parsed command in, ATT&CK matches out.

It works on the words Cowrie's own bash parser has already produced. Pipes,
";", "&&", "$(...)", quotes, variables and redirections are all dealt with by
Cowrie (shell/bashparse.py and shell/parser.py) before a command reaches us,
so there is no parsing here. Apart from rules.py this file imports nothing
from Cowrie and keeps no state, so it can be tested on its own.
"""

from __future__ import annotations

import functools
import posixpath
import re
from typing import Any, NamedTuple

from . import rules

# Programs that only start another program: "sudo wget ..." is really "wget ..."
WRAPPERS = frozenset({
    "sudo", "doas", "nohup", "busybox", "nice", "ionice", "timeout", "setsid",
    "env", "command", "exec", "time", "stdbuf", "taskset",
})

# Wrapper options that take the next word as their value ("sudo -u bob ls", "nice -n 5 ls")
OPTIONS_WITH_VALUE = frozenset({"-u", "-g", "-n", "-c", "-p", "-C", "-s", "-k"})

# Shells: "sh ./x" runs the file ./x
SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh"})


class Match(NamedTuple):
    rule_id: str
    technique: str
    stage: str


def program_name(word: str) -> str:
    """'/usr/bin/wget' -> 'wget'"""
    return posixpath.basename(word)


def unwrap(words: list[str]) -> list[str]:
    """Drop leading wrapper programs and their options.
    ['sudo', '-u', 'root', 'nohup', './x'] -> ['./x']"""
    words = list(words)
    for _ in range(5): # wrappers can be stacked ("sudo nohup ./x"); stop after a few
        if not words or program_name(words[0]) not in WRAPPERS:
            break
        wrapper = program_name(words.pop(0))
        while words and words[0].startswith("-"):
            option = words.pop(0)
            if option in OPTIONS_WITH_VALUE and words:
                words.pop(0) # the option's value
        if wrapper in ("timeout", "taskset") and words:
            words.pop(0) # the duration or CPU mask
        while wrapper == "env" and words and "=" in words[0]:
            words.pop(0) # NAME=VALUE settings
    return words


def files_written(words: list[str], redirects: list[dict[str, Any]]) -> list[str]:
    """The files a command writes: redirect targets ("> f", ">> f") plus tee, cp/mv
    destinations, sed -i files and dd of=. /dev/null and other /dev files do not count."""
    written = [str(r.get("target")) for r in redirects if r.get("type") == "file"]
    if words:
        program = program_name(words[0])
        operands = [w for w in words[1:] if not w.startswith("-")]
        if program == "tee":
            written += operands
        elif program in ("cp", "mv", "install", "ln") and operands:
            written.append(operands[-1])
        elif program == "sed" and any(w.startswith("-i") or w == "--in-place" for w in words[1:]):
            written += operands
        elif program == "dd":
            written += [w[3:] for w in words[1:] if w.startswith("of=")]
    return [w for w in written if not w.startswith("/dev/")]


@functools.cache
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def looks_like_miner(text: str) -> bool:
    """Used by hooks.py to pick the longer delay for a miner start."""
    return bool(_regex(rules.MINER).search(text))


def classify(words: list[str], redirects: list[dict[str, Any]], runs_dropped_file: bool = False) -> list[Match]:
    """Every rule this (already unwrapped) command matches. An empty list means
    the classifier is unsure: nothing is armed and nothing changes."""
    if not words:
        return []
    program = program_name(words[0])
    line = " ".join([program, *words[1:]])
    writes = files_written(words, redirects)

    matches = []
    for rule in rules.RULES:
        if rule.programs is not None and program not in rule.programs:
            continue
        if program in rule.skip:
            continue
        if rule.needs_write and not writes:
            continue
        if rule.pattern is not None:
            text = line if rule.field == "line" else "\n".join(writes)
            if not _regex(rule.pattern).search(text):
                continue
        matches.append(Match(rule.rule_id, rule.technique, rule.stage))

    if runs_dropped_file:
        matches.append(Match("run-dropped-file", "T1059.004", rules.EXECUTE))

    # Some matches cancel others (see rules.CANCELS)
    found = {m.rule_id for m in matches}
    cancelled = {c for rule_id in found for c in rules.CANCELS.get(rule_id, ())}
    return [m for m in matches if m.rule_id not in cancelled]


def highest_stage(matches: list[Match]) -> str | None:
    """The highest ladder stage among the matches (None if there are none)."""
    if not matches:
        return None
    return max((m.stage for m in matches), key=rules.STAGES.index)
