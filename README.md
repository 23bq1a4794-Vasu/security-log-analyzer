# Security Log Analyzer

A beginner-friendly Python cybersecurity project that analyzes authentication logs, detects repeated failed login attempts, and flags possible brute-force attacks.

## Features

- Parses structured authentication logs
- Counts successful and failed logins by IP address
- Detects repeated failures inside a configurable time window
- Assigns `LOW`, `MEDIUM`, or `HIGH` risk levels
- Exports findings to a CSV report
- Includes automated unit tests and sample data

## Log format

Each line uses the following pipe-separated format:

```text
2026-12-17T09:00:01 | 192.168.1.10 | LOGIN_FAILED | admin
```

## Run the analyzer

Python 3.10 or later is recommended. No third-party packages are required.

```bash
python src/log_analyzer.py sample_data/auth.log --output reports/security_report.csv
```

Change the detection threshold or time window:

```bash
python src/log_analyzer.py sample_data/auth.log --threshold 3 --window-minutes 5
```

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Detection logic

An IP address is flagged when it reaches the failure threshold within the configured time window. Risk is classified as:

- `LOW`: below the brute-force threshold
- `MEDIUM`: reaches the threshold
- `HIGH`: reaches twice the threshold or has failures against multiple usernames

## Skills demonstrated

Python, log analysis, authentication security, brute-force detection, CSV reporting, command-line interfaces, error handling, and unit testing.

## Ethical use

This project is intended only for defensive cybersecurity learning and authorized log analysis.

