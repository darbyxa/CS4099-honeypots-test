"""
CS4099 adaptive honeypot add-on for Cowrie 3.1.2.

This folder is mounted into the official cowrie/cowrie:3.1.2 container at
/cowrie/cowrie-git/src/cowrie/adaptive, so inside the container it is the
package cowrie.adaptive. The files inside it import each other with relative
imports ("from . import rules"), so they work under either name.

Files in this package:
    rules.py      the stage ladder, what each stage arms, and the ATT&CK rules (data only)
    classifier.py turns one parsed command into ATT&CK matches (no Cowrie imports)
    state.py      per-IP memory on disk: stage, fake processes, crontabs, kept files
    hooks.py      the functions the edited Cowrie files call, with the safe fallback
    commands.py   adaptive versions of uptime, w, kill/pkill/killall, crontab, nohup
    selftest.py   optional string-only check of the classifier (Cowrie never loads it)

The mode is set in cowrie.cfg, section [adaptive]:
    off       stock Cowrie, the hooks do nothing
    observe   classify and log only, attackers always get stock output (static arm)
    adaptive  classify, log, and arm the response actions (adaptive arm)
"""
