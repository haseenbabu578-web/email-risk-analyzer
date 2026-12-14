# Email Risk Analyzer

A rule-based Python phishing detection tool that analyzes emails for social-engineering warning signs, inspects URLs using regular expressions, calculates a numeric risk score, classifies each email as **Low**, **Medium**, or **High** risk, and explains why.

---

## How to Run

1. Ensure **Python 3.8+** is installed (uses only Python standard libraries: `csv`, `re`, `urllib.parse`).
2. Keep `email_risk_analyzer.py` and `sample_emails.csv` in the same directory.
3. Run:
   ```bash
   python email_risk_analyzer.py