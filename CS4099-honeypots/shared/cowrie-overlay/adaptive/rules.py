"""
Rules for the adaptive classifier. This file is data only: edit it to change
what the classifier recognises. Technique IDs follow MITRE ATT&CK v20.1.

Each rule says which stage of the ladder it is evidence for. A command can
match several rules; the highest stage among them is the one that counts.
"""

from __future__ import annotations

from typing import NamedTuple

# The ladder, lowest first. An IP only ever moves to the right.
UNCLASSIFIED = "UNCLASSIFIED"
DISCOVERY = "DISCOVERY"
DOWNLOAD = "DOWNLOAD"
EXECUTE = "EXECUTE"
PERSISTENCE = "PERSISTENCE"
STAGES = [UNCLASSIFIED, DISCOVERY, DOWNLOAD, EXECUTE, PERSISTENCE]

# What each stage arms (the design table). Arming is cumulative: an IP at a
# stage has the actions of that stage and of every stage below it, so a bot
# that plants an SSH key first (PERSISTENCE) still gets fake_exec later.
STAGE_ACTIONS: dict[str, frozenset[str]] = {
    UNCLASSIFIED: frozenset(), # standard Cowrie output
    DISCOVERY: frozenset(), # standard on purpose: verification probes are timeout-sensitive
    DOWNLOAD: frozenset({"keep_files"}),
    EXECUTE: frozenset({"fake_exec", "delay", "fake_procs", "keep_files"}),
    PERSISTENCE: frozenset({"keep_files", "keep_cron"}),
}


class Rule(NamedTuple):
    rule_id: str # short name written to the log
    technique: str # ATT&CK technique ID
    stage: str # the ladder stage this rule is evidence for
    programs: frozenset[str] | None = None # command names it applies to (None = any command)
    pattern: str | None = None # regex that must be found (None = the program name is enough)
    field: str = "line" # where the regex looks: "line" (program + arguments) or "writes" (files written)
    needs_write: bool = False # True = only counts if the command also writes to a file
    skip: frozenset[str] = frozenset() # command names this rule never applies to


def names(*words: str) -> frozenset[str]:
    return frozenset(words)


# --- Patterns (matched case-insensitively) ---

# A URL, a bare "1.2.3.4/path", or a bare "host.tld/path"
URL = r"(?:https?|ftp)://|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/|\b[\w-]+(?:\.[\w-]+)+(?::\d+)?/\S"

# Services bots use to learn their public IP (curl ipinfo.io, dig myip.opendns.com, ...)
PUBLIC_IP_SERVICE = (
    r"ipinfo\.io|ifconfig\.(?:me|co)|icanhazip|ipify\.org|ipecho\.net|checkip\."
    r"|ident\.me|ip-api\.com|wtfismyip|myip\.|whatismyip"
)

SYSTEM_INFO_FILES = (
    r"/proc/(?:cpuinfo|meminfo|version|stat)\b"
    r"|/etc/(?:os-release|issue|lsb-release|redhat-release|debian_version|hostname)\b"
    r"|/sys/class/dmi"
)
NETWORK_CONFIG_FILES = r"/etc/(?:resolv\.conf|hosts|network/interfaces)\b|/proc/net/(?:route|arp|dev)\b"

TFTP_GET = r"(?:^|\s)(?:-g|get)(?:\s|$)" # "tftp -g -r x 1.2.3.4" or "tftp 1.2.3.4 -c get x"
SCP_SINK = r"(?:^|\s)-[a-z]*t" # "scp -t /tmp": the attacker is uploading to us
HEX_BYTES = r"\\x[0-9a-f]{2}|\\[0-7]{3}" # echo -ne "\x7f\x45..." or "\177\105..."
BASE64_DECODE = r"(?:^|\s)(?:--decode|-[a-z]*d[a-z]*)\b" # -d, -di, --decode

MINER = (
    r"xmrig|xmr-stak|minerd|cpuminer|ccminer|nbminer|lolminer|phoenixminer|nanominer|srbminer"
    r"|stratum\+(?:tcp|ssl|tls)://|--donate-level|--cpu-max-threads-hint|randomx|cryptonight"
    r"|moneroocean|supportxmr|c3pool|nanopool|minexmr|hashvault|herominers|unmineable|2miners|nicehash"
)

# Programs that only fetch, inspect, move or kill files and processes. A miner
# name in their arguments ("wget .../xmrig", "pkill xmrig") is not a miner start.
NOT_A_MINER_START = names(
    "wget", "curl", "tftp", "ftpget", "scp", "echo", "printf", "cat", "head", "tail",
    "grep", "egrep", "fgrep", "less", "more", "strings", "wc", "ls", "find", "locate",
    "rm", "cp", "mv", "ln", "chmod", "chown", "chattr", "touch", "mkdir", "tar",
    "unzip", "gzip", "gunzip", "file", "stat", "du", "which", "whereis", "md5sum",
    "sha256sum", "ps", "pgrep", "pidof", "kill", "pkill", "killall", "crontab", "sed",
    "awk", "base64", "dd", "tee", "cd", "history",
)

# "crontab" with no -l / -r style flag installs a crontab ("crontab -", "crontab file", "crontab -e").
# The (?!...) part means "and nowhere later is there a flag like -l, -r or -ir".
CRONTAB_INSTALL = r"^crontab(?!.*\s-\w*[lr]\b)"
CRON_FILES = r"/etc/crontab|/etc/cron\.|/var/spool/cron"


RULES: list[Rule] = [
    # UNCLASSIFIED: shell probes ("echo ok"). Logged, but they never move the ladder.
    Rule("echo-probe", "T1059.004", UNCLASSIFIED, names("echo", "printf")),

    # DISCOVERY
    Rule("system-info", "T1082", DISCOVERY, names(
        "uname", "lscpu", "nproc", "getconf", "hostnamectl", "hostname", "dmidecode",
        "lspci", "lsb_release", "free", "df", "uptime", "arch")),
    Rule("system-info-files", "T1082", DISCOVERY, None, SYSTEM_INFO_FILES),
    Rule("user-info", "T1033", DISCOVERY, names("whoami", "id", "w", "who", "users", "last", "lastlog", "groups")),
    Rule("network-config", "T1016", DISCOVERY, names("ifconfig", "ip", "route", "arp", "iwconfig", "nmcli")),
    Rule("network-config-files", "T1016", DISCOVERY, None, NETWORK_CONFIG_FILES),
    Rule("internet-check", "T1016.001", DISCOVERY, names("ping", "ping6", "traceroute", "tracepath")),
    Rule("public-ip-lookup", "T1016.001", DISCOVERY, names("curl", "wget", "dig", "nslookup", "host"), PUBLIC_IP_SERVICE),
    Rule("connections", "T1049", DISCOVERY, names("netstat", "ss", "lsof")),
    Rule("processes", "T1057", DISCOVERY, names("ps", "pgrep", "pidof", "top", "htop", "pstree")),
    Rule("files", "T1083", DISCOVERY, names("ls", "dir", "find", "locate", "du", "tree", "stat", "file", "pwd")),

    # DOWNLOAD
    Rule("http-download", "T1105", DOWNLOAD, names("wget", "curl", "fetch", "aria2c", "lwp-download"), URL),
    Rule("tftp-download", "T1105", DOWNLOAD, names("tftp"), TFTP_GET),
    Rule("ftp-download", "T1105", DOWNLOAD, names("ftpget")),
    Rule("scp-upload", "T1105", DOWNLOAD, names("scp"), SCP_SINK),
    Rule("echo-dropper", "T1105", DOWNLOAD, names("echo", "printf"), HEX_BYTES, needs_write=True),
    Rule("base64-dropper", "T1105", DOWNLOAD, names("base64"), BASE64_DECODE, needs_write=True),
    # SFTP uploads are recorded as "sftp-upload" (T1105) by hooks.on_sftp_upload

    # EXECUTE
    # Running a dropped file is "run-dropped-file" (T1059.004). It needs the
    # filesystem, so classifier.classify adds it from the flag hooks.py passes in.
    Rule("miner", "T1496.001", EXECUTE, None, MINER, skip=NOT_A_MINER_START),

    # PERSISTENCE
    Rule("ssh-key", "T1098.004", PERSISTENCE, None, r"authorized_keys", field="writes"),
    Rule("ssh-key-lock", "T1098.004", PERSISTENCE, names("chattr"), r"\.ssh|authorized_keys"),
    Rule("crontab-install", "T1053.003", PERSISTENCE, names("crontab"), CRONTAB_INSTALL),
    Rule("cron-files", "T1053.003", PERSISTENCE, None, CRON_FILES, field="writes"),
    Rule("add-user", "T1136.001", PERSISTENCE, names("useradd", "adduser")),
    Rule("passwd-file", "T1136.001", PERSISTENCE, None, r"/etc/passwd\b", field="writes"),
    Rule("change-password", "T1531", PERSISTENCE, names("passwd", "chpasswd", "usermod", "userdel", "deluser")),
    Rule("shadow-file", "T1531", PERSISTENCE, None, r"/etc/shadow\b", field="writes"),
]

# When the rule on the left matches, the rules on the right are dropped for that
# command: "curl ipinfo.io" is a public IP lookup, not a download.
CANCELS: dict[str, tuple[str, ...]] = {
    "public-ip-lookup": ("http-download",),
}
