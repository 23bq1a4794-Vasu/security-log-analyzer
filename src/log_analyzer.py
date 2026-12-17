"""Analyze authentication logs and detect possible brute-force attacks."""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable


ALLOWED_EVENTS = {"LOGIN_FAILED", "LOGIN_SUCCESS"}


@dataclass(frozen=True)
class LogEntry:
    timestamp: datetime
    ip_address: str
    event: str
    username: str


@dataclass(frozen=True)
class Finding:
    ip_address: str
    failed_attempts: int
    successful_attempts: int
    targeted_users: int
    brute_force_detected: bool
    risk_level: str


def parse_log_line(line: str, line_number: int) -> LogEntry:
    """Parse one pipe-separated log line into a LogEntry."""
    parts = [part.strip() for part in line.split("|")]
    if len(parts) != 4:
        raise ValueError(f"Line {line_number}: expected 4 fields, found {len(parts)}")

    timestamp_text, ip_address, event, username = parts
    try:
        timestamp = datetime.fromisoformat(timestamp_text)
    except ValueError as exc:
        raise ValueError(f"Line {line_number}: invalid timestamp '{timestamp_text}'") from exc

    if event not in ALLOWED_EVENTS:
        raise ValueError(f"Line {line_number}: unsupported event '{event}'")
    if not ip_address or not username:
        raise ValueError(f"Line {line_number}: IP address and username are required")

    return LogEntry(timestamp, ip_address, event, username)


def load_entries(log_path: Path) -> list[LogEntry]:
    """Load valid entries from a log file, ignoring empty lines and comments."""
    entries: list[LogEntry] = []
    with log_path.open(encoding="utf-8") as log_file:
        for line_number, raw_line in enumerate(log_file, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            entries.append(parse_log_line(line, line_number))
    return sorted(entries, key=lambda entry: entry.timestamp)


def has_failure_burst(
    timestamps: Iterable[datetime], threshold: int, window: timedelta
) -> bool:
    """Return True if threshold failures occur inside the configured window."""
    ordered = sorted(timestamps)
    left = 0
    for right, current in enumerate(ordered):
        while current - ordered[left] > window:
            left += 1
        if right - left + 1 >= threshold:
            return True
    return False


def analyze_entries(
    entries: Iterable[LogEntry], threshold: int = 5, window_minutes: int = 10
) -> list[Finding]:
    """Aggregate activity per IP and classify its risk."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    failures: dict[str, list[datetime]] = defaultdict(list)
    successes: dict[str, int] = defaultdict(int)
    users: dict[str, set[str]] = defaultdict(set)
    all_ips: set[str] = set()

    for entry in entries:
        all_ips.add(entry.ip_address)
        users[entry.ip_address].add(entry.username)
        if entry.event == "LOGIN_FAILED":
            failures[entry.ip_address].append(entry.timestamp)
        else:
            successes[entry.ip_address] += 1

    window = timedelta(minutes=window_minutes)
    findings: list[Finding] = []
    for ip_address in sorted(all_ips):
        failed_count = len(failures[ip_address])
        targeted_users = len(users[ip_address])
        detected = has_failure_burst(failures[ip_address], threshold, window)

        if detected and (failed_count >= threshold * 2 or targeted_users >= 3):
            risk_level = "HIGH"
        elif detected:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        findings.append(
            Finding(
                ip_address=ip_address,
                failed_attempts=failed_count,
                successful_attempts=successes[ip_address],
                targeted_users=targeted_users,
                brute_force_detected=detected,
                risk_level=risk_level,
            )
        )

    return sorted(
        findings,
        key=lambda item: (item.risk_level != "HIGH", item.risk_level != "MEDIUM", -item.failed_attempts),
    )


def write_csv(findings: Iterable[Finding], output_path: Path) -> None:
    """Write findings to a CSV report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ip_address",
        "failed_attempts",
        "successful_attempts",
        "targeted_users",
        "brute_force_detected",
        "risk_level",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(
                {
                    "ip_address": finding.ip_address,
                    "failed_attempts": finding.failed_attempts,
                    "successful_attempts": finding.successful_attempts,
                    "targeted_users": finding.targeted_users,
                    "brute_force_detected": finding.brute_force_detected,
                    "risk_level": finding.risk_level,
                }
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect possible brute-force activity in authentication logs."
    )
    parser.add_argument("log_file", type=Path, help="Path to the authentication log")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/security_report.csv"),
        help="CSV report path (default: reports/security_report.csv)",
    )
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=10)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        entries = load_entries(args.log_file)
        findings = analyze_entries(entries, args.threshold, args.window_minutes)
        write_csv(findings, args.output)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1

    alerts = sum(finding.brute_force_detected for finding in findings)
    print(f"Analyzed {len(entries)} log entries from {len(findings)} IP addresses.")
    print(f"Possible brute-force sources detected: {alerts}")
    print(f"Report written to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

