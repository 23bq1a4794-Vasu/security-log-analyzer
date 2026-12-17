# Security Log Analyzer

This is a beginner Python cybersecurity project. I created it to understand how login logs can be checked for repeated failed login attempts.

## What the program does

- Reads login records from a text file
- Counts successful and failed logins for each IP address
- Marks an IP as suspicious when it has three or more failed logins
- Saves the result in a CSV file

## Project files

```text
src/log_analyzer.py          Main Python program
sample_data/auth.log         Sample login data
reports/security_report.csv  Output report
tests/test_log_analyzer.py   Basic test cases
```

## How to run

Python 3 is required. This project does not need any extra packages.

```bash
python src/log_analyzer.py sample_data/auth.log
```

The report will be created inside the `reports` folder.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

## What I learned

- Reading a text file using Python
- Using dictionaries and loops
- Counting failed login attempts
- Writing results into a CSV file
- Writing basic unit tests

This project is only for learning and defensive security practice.
