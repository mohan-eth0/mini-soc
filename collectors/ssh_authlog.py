#!/usr/bin/env python3

import os
import re
import time

RE_SSH_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
RE_SSH_ACCEPT = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
RE_SUDO_FAIL = re.compile(
    r"sudo(?:\[\d+\])?:.*authentication failure.*user=(?P<user>\S+)"
)


def parse_lines(lines, now=None):
    if now is None:
        now = time.time()

    events = []
    for line in lines:
        line = line.rstrip("\n")

        m_fail = RE_SSH_FAILED.search(line)
        if m_fail:
            events.append({
                "source": "authlog",
                "type": "ssh_failed",
                "ip": m_fail.group("ip"),
                "user": m_fail.group("user"),
                "timestamp": now,
                "raw": line,
            })
            continue

        m_acc = RE_SSH_ACCEPT.search(line)
        if m_acc:
            events.append({
                "source": "authlog",
                "type": "ssh_success",
                "ip": m_acc.group("ip"),
                "user": m_acc.group("user"),
                "timestamp": now,
                "raw": line,
            })
            continue

        m_sudo = RE_SUDO_FAIL.search(line)
        if m_sudo:
            events.append({
                "source": "authlog",
                "type": "sudo_failed",
                "ip": "127.0.0.1",
                "user": m_sudo.group("user"),
                "timestamp": now,
                "raw": line,
            })

    return events


def collect(log_path="/var/log/auth.log"):
    """
    Auth log collector for SSH and sudo events.
    Returns [] cleanly if the log file does not exist or is unreadable.
    """
    if not log_path or not os.path.exists(log_path):
        return []

    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            return parse_lines(f.readlines())
    except OSError:
        return []
