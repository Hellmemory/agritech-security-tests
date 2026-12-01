# AgriTech — Automated Web & Mobile Security Testing (PoC)

Proof-of-Concept prototype for the 3rd Semester Cybersecurity Exam Project at Erhvervsakademi Dania. The project demonstrates automated OWASP Top 10 security testing across local HTTP endpoints and real mobile browsers using Robot Framework and BrowserStack.

## Repository Contents
- `app.py` — Isolated Flask test portal using synthetic farm data and a global `SECURITY_MODE` toggle (`False` = vulnerable baseline, `True` = hardened).
- `security_tests.robot` — Local HTTP security test suite using `RequestsLibrary` (IDOR, Session Cookie flags, Reflected XSS, and HTTP Security Headers).
- `browserstack_tests.robot` — Cross-platform real-device mobile test suite using `SeleniumLibrary`, BrowserStack Automate, and `BrowserStackLocal`.

## Setup & Execution

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt