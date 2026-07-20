# Password Strength Checker

A cybersecurity-focused Python application that evaluates password strength, detects weak patterns, estimates attack resistance, and helps users create stronger credentials.

## Features

- **Password strength analysis** — scoring (0–100) with ratings: Weak, Medium, Strong, Very Strong
- **Policy checks** — length, uppercase, lowercase, digits, special characters
- **Pattern detection** — sequential characters, repeated chars, keyboard patterns, repeated substrings
- **Common password detection** — compares against a built-in list of frequently used/leaked passwords
- **Entropy estimation** — Shannon entropy in bits
- **Attack estimates** — brute-force timing for online/offline scenarios; dictionary attack assessment
- **Secure password generator** — random passwords and memorable passphrases
- **Password history** — tracks past analyses (stores hashes only, never plaintext)
- **Report generation** — export detailed text reports
- **GUI** — real-time feedback via Tkinter

## Requirements

- Python 3.10 or higher
- No third-party packages (stdlib only)

## Quick Start

```bash
cd password-strength-checker
python main.py
```

### CLI Usage

```bash
# Analyze a password (avoid on shared systems — visible in shell history)
python main.py --cli "MyP@ssw0rd123"

# Save report to file
python main.py --cli "MyP@ssw0rd123" --save-report

# Generate a secure password
python main.py --generate --length 20

# Generate a passphrase
python main.py --passphrase
```

## Project Structure

```
password-strength-checker/
├── main.py                 # Entry point (GUI or CLI)
├── requirements.txt
├── README.md
├── src/
│   ├── analyzer.py         # Core strength analysis & scoring
│   ├── patterns.py         # Sequential/repeated pattern detection
│   ├── entropy.py          # Entropy calculation
│   ├── attack_estimator.py # Brute-force & dictionary estimates
│   ├── generator.py        # Password & passphrase generator
│   ├── history.py          # Analysis history (hashed)
│   ├── report.py           # Text report generation
│   └── gui.py              # Tkinter interface
├── data/
│   └── common_passwords.txt
└── reports/                # Saved reports (created at runtime)
```

## Security Notes

- Passwords entered in CLI mode may appear in shell history — prefer the GUI for sensitive input
- History stores only SHA-256 hashes (truncated), not plaintext passwords
- Common password list is illustrative; production systems should use larger breach corpuses (e.g., Have I Been Pwned)

## License

Educational project — use freely for learning and demonstration.
