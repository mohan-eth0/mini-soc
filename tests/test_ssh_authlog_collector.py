import time
from collectors.ssh_authlog import collect
from engine.rule_engine import evaluate


def test_collect_missing_file_returns_empty(tmp_path):
    missing = tmp_path / "missing_auth.log"
    assert collect(str(missing)) == []


def test_collect_parses_ssh_and_sudo_events(tmp_path):
    sample_log = tmp_path / "auth.log"
    sample_log.write_text(
        "\n".join([
            "Dec 18 01:10:01 mohan sshd[101]: Failed password for root from 10.1.1.75 port 51234 ssh2",
            "Dec 18 01:10:02 mohan sshd[102]: Accepted password for root from 10.1.1.75 port 51235 ssh2",
            "Dec 18 01:10:03 mohan sudo: pam_unix(sudo:auth): authentication failure; logname=happy uid=1000 euid=0 tty=/dev/pts/0 ruser=happy rhost=  user=happy",
        ])
        + "\n",
        encoding="utf-8",
    )

    events = collect(str(sample_log))
    assert len(events) == 3
    assert [e["type"] for e in events] == ["ssh_failed", "ssh_success", "sudo_failed"]
    assert events[0]["ip"] == "10.1.1.75"
    assert events[0]["user"] == "root"
    assert events[1]["ip"] == "10.1.1.75"
    assert events[2]["user"] == "happy"


def test_collected_brute_force_triggers_rule_engine(tmp_path):
    sample_log = tmp_path / "auth_bf.log"
    now = time.time()
    lines = [
        f"Dec 18 01:15:0{i} mohan sshd[20{i}]: Failed password for admin from 10.1.1.88 port 4000{i} ssh2"
        for i in range(5)
    ]
    sample_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    events = collect(str(sample_log))
    for ev in events:
        ev["timestamp"] = now

    detections = evaluate(events)
    assert len(detections) == 1
    assert detections[0]["rule"] == "SSH_BRUTE_FORCE"
    assert detections[0]["ip"] == "10.1.1.88"
