#!/usr/bin/env python3
"""Exercise auditd process_vm access ingestion and fail-closed startup.

The collector must start at the end of the audit log, so retained history is
not reported again; buffer a record until its newline arrives; and follow
rename-and-recreate and copytruncate rotation without losing or replaying a
record.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HISTORY_ACTOR = 1111
APPENDED_ACTOR = 2222
PARTIAL_ACTOR = 3333
BEFORE_RENAME_ACTOR = 4444
AFTER_RENAME_ACTOR = 5555
BEFORE_TRUNCATE_ACTOR = 6666
AFTER_TRUNCATE_ACTOR = 7777

SCAN_TIMEOUT_SECONDS = 15.0


def audit_record(target_pid: int, actor_pid: int, serial: int) -> str:
    return (
        f"type=SYSCALL msg=audit(1785686400.{serial:03d}:{serial}): "
        "arch=c000003e syscall=311 success=yes exit=8 "
        f"a0={target_pid:x} a1=0 a2=0 a3=0 items=0 ppid=1 pid={actor_pid} "
        'comm="fixture" exe="/tmp/fixture" key="anticheat_process_vm"\n'
    )


def append(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def read_events(event_log: Path) -> list[dict]:
    if not event_log.exists():
        return []
    events = []
    for line in event_log.read_text(encoding="utf-8").splitlines():
        # The collector may be mid-write; ignore an incomplete last line.
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def last_scan_id(events: list[dict]) -> int:
    scans = [
        event.get("details", {}).get("scan_id", 0)
        for event in events
        if event.get("event") == "scan_completed"
    ]
    return max(scans, default=0)


def wait_for_scans(
    event_log: Path, collector: subprocess.Popen, count: int = 2
) -> list[dict]:
    """Wait until `count` full scans have completed after this call."""
    start = last_scan_id(read_events(event_log))
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if collector.poll() is not None:
            raise RuntimeError(f"collector exited early with {collector.returncode}")
        events = read_events(event_log)
        if last_scan_id(events) >= start + count:
            return events
        time.sleep(0.05)
    raise RuntimeError("collector did not complete the expected scans in time")


def wait_for_event(
    event_log: Path, collector: subprocess.Popen, name: str
) -> list[dict]:
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if collector.poll() is not None:
            raise RuntimeError(f"collector exited early with {collector.returncode}")
        events = read_events(event_log)
        if any(event.get("event") == name for event in events):
            return events
        time.sleep(0.05)
    raise RuntimeError(f"collector did not emit {name}")


def actor_counts(events: list[dict]) -> dict[int, int]:
    counts: dict[int, int] = {}
    for event in events:
        if event.get("event") != "linux_process_vm_access_observed":
            continue
        actor = event.get("details", {}).get("actor_pid")
        counts[actor] = counts.get(actor, 0) + 1
    return counts


def expect_counts(events: list[dict], expected: dict[int, int], stage: str) -> None:
    counts = actor_counts(events)
    if counts != expected:
        raise RuntimeError(f"{stage}: expected signals {expected}, found {counts}")


def rotation_reasons(events: list[dict]) -> list[str]:
    return [
        event.get("details", {}).get("reason", "")
        for event in events
        if event.get("event") == "linux_kernel_audit_rotated"
    ]


def check_history_not_replayed_once(
    collector: Path, root: Path, target_pid: int
) -> None:
    """A one-shot scan of a log that only holds history reports nothing."""
    audit_log = root / "once-audit.log"
    event_log = root / "once-events.jsonl"
    audit_log.write_text(audit_record(target_pid, HISTORY_ACTOR, 1), encoding="utf-8")
    result = subprocess.run(
        [
            str(collector),
            "--pid",
            str(target_pid),
            "--audit-log",
            str(audit_log),
            "--require-kernel-audit",
            "--once",
            "--quiet",
            "--log",
            str(event_log),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"collector exited with {result.returncode}: {result.stderr}"
        )
    events = read_events(event_log)
    if not any(e.get("event") == "linux_kernel_audit_connected" for e in events):
        raise RuntimeError("one-shot collector did not connect to the audit log")
    expect_counts(events, {}, "one-shot startup with history")


def check_live_tail(collector_path: Path, root: Path, target_pid: int) -> None:
    audit_log = root / "audit.log"
    rotated_log = root / "audit.log.1"
    event_log = root / "events.jsonl"
    audit_log.write_text(
        audit_record(target_pid, HISTORY_ACTOR, 1)
        + audit_record(target_pid, HISTORY_ACTOR, 2),
        encoding="utf-8",
    )
    collector = subprocess.Popen(
        [
            str(collector_path),
            "--pid",
            str(target_pid),
            "--audit-log",
            str(audit_log),
            "--require-kernel-audit",
            "--interval-ms",
            "1000",
            "--quiet",
            "--log",
            str(event_log),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_event(event_log, collector, "linux_kernel_audit_connected")

        # 1. Startup with existing history: nothing is replayed.
        events = wait_for_scans(event_log, collector)
        expect_counts(events, {}, "startup with history")

        # 2. A record appended after startup is reported once.
        append(audit_log, audit_record(target_pid, APPENDED_ACTOR, 3))
        events = wait_for_scans(event_log, collector)
        expect_counts(events, {APPENDED_ACTOR: 1}, "appended record")
        signal_event = next(
            e for e in events if e.get("event") == "linux_process_vm_access_observed"
        )
        details = signal_event.get("details", {})
        if (
            signal_event.get("severity") != "high"
            or details.get("operation") != "process_vm_writev"
            or details.get("success") is not True
        ):
            raise RuntimeError("audit signal fields were not classified correctly")

        # 3. A partial final line is held until its newline arrives. The split
        #    falls before key=, which is the last field of the record.
        record = audit_record(target_pid, PARTIAL_ACTOR, 4)
        split = record.index("comm=")
        append(audit_log, record[:split])
        events = wait_for_scans(event_log, collector)
        expect_counts(events, {APPENDED_ACTOR: 1}, "partial line pending")
        append(audit_log, record[split:])
        events = wait_for_scans(event_log, collector)
        expect_counts(
            events, {APPENDED_ACTOR: 1, PARTIAL_ACTOR: 1}, "partial line completed"
        )

        # 4. Rename-and-recreate rotation: the tail of the old generation and
        #    the head of the new one are each reported once.
        append(audit_log, audit_record(target_pid, BEFORE_RENAME_ACTOR, 5))
        os.rename(audit_log, rotated_log)
        append(audit_log, audit_record(target_pid, AFTER_RENAME_ACTOR, 6))
        events = wait_for_scans(event_log, collector)
        expect_counts(
            events,
            {
                APPENDED_ACTOR: 1,
                PARTIAL_ACTOR: 1,
                BEFORE_RENAME_ACTOR: 1,
                AFTER_RENAME_ACTOR: 1,
            },
            "rename rotation",
        )
        if rotation_reasons(events) != ["rotated"]:
            raise RuntimeError(
                f"rename rotation was not reported: {rotation_reasons(events)}"
            )

        # 5. copytruncate rotation: the same inode shrinks and starts over.
        append(audit_log, audit_record(target_pid, BEFORE_TRUNCATE_ACTOR, 7))
        events = wait_for_scans(event_log, collector)
        if actor_counts(events).get(BEFORE_TRUNCATE_ACTOR) != 1:
            raise RuntimeError("record before copytruncate was not reported once")
        with audit_log.open("r+", encoding="utf-8") as handle:
            handle.truncate(0)
            handle.write(audit_record(target_pid, AFTER_TRUNCATE_ACTOR, 8))
            handle.flush()
            os.fsync(handle.fileno())
        events = wait_for_scans(event_log, collector)
        expect_counts(
            events,
            {
                APPENDED_ACTOR: 1,
                PARTIAL_ACTOR: 1,
                BEFORE_RENAME_ACTOR: 1,
                AFTER_RENAME_ACTOR: 1,
                BEFORE_TRUNCATE_ACTOR: 1,
                AFTER_TRUNCATE_ACTOR: 1,
            },
            "copytruncate rotation",
        )
        if rotation_reasons(events) != ["rotated", "truncated"]:
            raise RuntimeError(
                f"copytruncate was not reported: {rotation_reasons(events)}"
            )
        if any(e.get("event") == "linux_kernel_audit_lost" for e in events):
            raise RuntimeError("rotation was reported as a lost audit source")
    finally:
        if collector.poll() is None:
            collector.send_signal(signal.SIGTERM)
        try:
            _, stderr = collector.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            collector.kill()
            _, stderr = collector.communicate()
    if collector.returncode != 0:
        raise RuntimeError(f"collector exited with {collector.returncode}: {stderr}")


def check_missing_fails_closed(collector: Path, root: Path, target_pid: int) -> None:
    missing_result = subprocess.run(
        [
            str(collector),
            "--pid",
            str(target_pid),
            "--audit-log",
            str(root / "missing-audit.log"),
            "--require-kernel-audit",
            "--once",
            "--quiet",
            "--log",
            str(root / "missing-events.jsonl"),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if missing_result.returncode != 6:
        raise RuntimeError("required missing audit source did not fail closed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--collector", type=Path, required=True)
    arguments = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="anticheat-linux-audit-") as directory:
        root = Path(directory)
        target_pid = os.getpid()
        check_history_not_replayed_once(arguments.collector, root, target_pid)
        check_live_tail(arguments.collector, root, target_pid)
        check_missing_fails_closed(arguments.collector, root, target_pid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
