"""A simple Python program to check login logs for repeated failures."""

import csv
import sys


def read_log_file(file_name):
    """Read the log file and return valid log records."""
    records = []

    with open(file_name, "r", encoding="utf-8") as log_file:
        for line in log_file:
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = [value.strip() for value in line.split("|")]

            if len(parts) != 4:
                print("Skipped an invalid log line:", line)
                continue

            timestamp, ip_address, event, username = parts
            records.append(
                {
                    "timestamp": timestamp,
                    "ip_address": ip_address,
                    "event": event,
                    "username": username,
                }
            )

    return records


def analyze_records(records, failure_limit=3):
    """Count login results for every IP address."""
    activity = {}

    for record in records:
        ip_address = record["ip_address"]

        if ip_address not in activity:
            activity[ip_address] = {
                "failed_attempts": 0,
                "successful_attempts": 0,
            }

        if record["event"] == "LOGIN_FAILED":
            activity[ip_address]["failed_attempts"] += 1
        elif record["event"] == "LOGIN_SUCCESS":
            activity[ip_address]["successful_attempts"] += 1

    results = []

    for ip_address, counts in activity.items():
        suspicious = counts["failed_attempts"] >= failure_limit

        results.append(
            {
                "ip_address": ip_address,
                "failed_attempts": counts["failed_attempts"],
                "successful_attempts": counts["successful_attempts"],
                "suspicious": suspicious,
            }
        )

    return results


def save_report(results, output_file):
    """Save the analysis as a CSV file."""
    headings = [
        "ip_address",
        "failed_attempts",
        "successful_attempts",
        "suspicious",
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as report:
        writer = csv.DictWriter(report, fieldnames=headings)
        writer.writeheader()
        writer.writerows(results)


def main():
    if len(sys.argv) < 2:
        print("Usage: python src/log_analyzer.py sample_data/auth.log")
        return

    log_file = sys.argv[1]
    output_file = "reports/security_report.csv"

    records = read_log_file(log_file)
    results = analyze_records(records)
    save_report(results, output_file)

    print("Total log records checked:", len(records))

    for result in results:
        if result["suspicious"]:
            print("Suspicious IP found:", result["ip_address"])

    print("Report saved to:", output_file)


if __name__ == "__main__":
    main()
