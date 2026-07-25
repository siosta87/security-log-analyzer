# Automated Security Log Analyzer with Geo-IP

A lightweight Python-based security script developed as part of a professional cybersecurity portfolio.
This tool parses mock authentication logs, detects brute-force attacks, identifies privilege escalation attempts, and performs Geo-IP threat intelligence lookups.
## Features
* Regular expression pattern matching for authentication telemetry
* Threshold-based brute-force attack detection
* High-privilege command execution tracking (sudo/su)
* Integrated Geo-IP context gathering with local fallbacks
* Structured JSON reporting for SIEM integration

## How to Run
1. Ensure your mock log file (`auth_mock.log`) and script (`log_analyzer.py`) are in the same directory.
2. Execute the analyzer:
   ```bash
   python3 log_analyzer.py
