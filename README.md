# Phishing Email Analyzer

A Python-based cybersecurity tool that analyzes emails for phishing indicators using multiple detection techniques. Supports manual input, OCR screen capture, and batch CSV scanning. Built as a portfolio project to simulate real-world SOC (Security Operations Center) triage workflows.

---

## Features

- **Manual Input** — Type in email details and get an instant risk analysis
- **OCR Screen Capture** — Screenshot any email on your screen and let the tool read and analyze it automatically
- **Batch CSV Scanning** — Scan hundreds of emails at once from a CSV file and get a ranked summary report
- **Risk Scoring Engine** — Scores each email based on sender domain, urgency keywords, spoofing indicators, URL presence, and display name mismatches
- **Auto Report Saving** — Every scan automatically saves a timestamped `.txt` report to a `reports/` folder
- **Color Coded Output** — CRITICAL in red, WARNING in yellow, CLEAN in green
- **Cross-Platform** — Works on macOS and Windows

---

## Screenshots

### Main Menu

![Main Menu](images/menu.png)

### Manual Scan — CRITICAL RISK Result

![Manual Scan](images/manual_scan.png)

### OCR Scan — Email Screenshot Input

![OCR Email](images/email_screenshot.png)

### OCR Scan — Analysis Result

![OCR Scan Result](images/ocr_scan.png)

### Batch CSV Scan — Summary

![Batch Scan](images/batch_scan.png)

### Auto-Generated Report

![Report Sample](images/report_sample.png)

---

## Installation

### Requirements

- Python 3.9 or higher
- Tesseract OCR (required for OCR screen capture mode)

---

### Step 1 — Install Tesseract OCR

**macOS:**

```bash
brew install tesseract
```

**Windows:**
Download and install from:

```
https://github.com/UB-Mannheim/tesseract/wiki
```

Default install path: `C:\Program Files\Tesseract-OCR\tesseract.exe`

---

### Step 2 — Install Python Dependencies

```bash
pip3 install pytesseract Pillow colorama
```

---

### Step 3 — Clone the Repository

```bash
git clone https://github.com/yourusername/phishing-email-analyzer.git
cd phishing-email-analyzer
```

---

## Usage

Run the analyzer:

```bash
python3 analyzer.py
```

You will see the main menu:

```
=======================================================
          PHISHING EMAIL ANALYZER
          You are running on: macOS
=======================================================

Select input method:
  [1] Manual Input  (type email details)
  [2] OCR Scan      (screenshot email on screen)
  [3] Batch Scan    (scan a CSV file of emails)
  [4] Exit
```

---

### Option 1 — Manual Input

Enter the sender name, sender email, subject line, and email body manually. The tool will analyze it and print a full risk report.

---

### Option 2 — OCR Scan

1. Open the suspicious email on your screen
2. **macOS** — Press `Cmd + Shift + 4` and drag to select the email content
3. **Windows** — Press `Win + Shift + S` and drag to select the email content
4. Rename the screenshot to `email_screenshot.png` and save it to your Desktop
5. Press Enter in the terminal — the tool will read and analyze it automatically

---

### Option 3 — Batch CSV Scan

Prepare a CSV file with the following columns:

```
sender_name, sender_email, subject, body
```

Example `test_emails.csv`:

```
sender_name,sender_email,subject,body
PayPal Support,support@paypa1-secure.com,URGENT account suspended,Click here to verify https://paypa1-login.com
Google Team,noreply@google.com,Weekly summary,Here is your weekly account summary.
```

Run the tool, choose option 3, and enter your CSV file path — or press Enter to use `test_emails.csv`.

---

## Detection Methods

| Method                       | Description                                                                   |
| ---------------------------- | ----------------------------------------------------------------------------- |
| Sender Domain Analysis       | Checks if sender domain matches a list of known legitimate domains            |
| Suspicious Keyword Detection | Flags domains containing keywords like `secure`, `verify`, `login`            |
| Urgency Keyword Detector     | Detects phrases like `act now`, `suspended`, `click here` in subject and body |
| URL Extractor                | Extracts all URLs from the email body for manual review                       |
| Brand Spoofing Detector      | Detects when an email claims to be from a known brand but uses a fake domain  |
| Display Name Mismatch        | Flags when the sender display name does not match the actual sending domain   |

---

## Risk Score Guide

| Score | Verdict       | Meaning                                         |
| ----- | ------------- | ----------------------------------------------- |
| 0     | LOW RISK      | Email appears legitimate                        |
| 1 – 3 | MEDIUM RISK   | Treat with caution, do not click links          |
| 4 – 6 | HIGH RISK     | Likely phishing, do not reply or click anything |
| 7+    | CRITICAL RISK | Almost certainly phishing, report immediately   |

---

## Report Output

Every scan automatically saves a timestamped report to the `reports/` folder:

```
reports/scan_report_2026-03-07_14-32-01.txt
```

Reports include the date and time, sender details, all flags detected, URLs found, risk score, verdict, and advice.

---

## What I Learned

This project started as a simple idea — build a tool that could detect phishing emails using Python. What I didn't expect was how much it would grow.

**The biggest technical challenge was getting OCR to work.** The original plan was to use `pyautogui` to automatically capture screenshots, but the installation kept failing due to a missing Xcode compiler on my Mac. After troubleshooting, I switched to a simpler approach — the user takes a screenshot using the Mac's built-in `Cmd + Shift + 4` shortcut, saves it to the Desktop, and the tool reads it from there using `pytesseract` and `Pillow`. Once I found that Tesseract was installed at `/opt/homebrew/bin/tesseract` instead of the default `/usr/local/bin/tesseract`, everything clicked. That's also why the tool now auto-detects the correct path based on the operating system using `platform.system()`.

**Other things I learned along the way:**

- How to use `pytesseract` and `Pillow` to extract real text from screenshots using OCR
- How `platform.system()` makes a Python tool cross-platform — detecting `Darwin` (macOS) vs `Windows` automatically and adjusting paths accordingly
- How to structure a `while True` main menu loop so the tool stays open after each scan instead of exiting
- How to use Python's `csv` module to read spreadsheet data row by row for batch processing
- How `colorama` adds terminal colors that work on both Mac and Windows without any extra configuration
- How `datetime` timestamps can be used to auto-generate unique filenames for scan reports
- How to use a `silent=True` parameter to run the same `analyze()` function in both single and batch mode without duplicating code

**The project grew in ways I didn't originally plan:**

- What started as a single manual input tool became a 3-mode scanner
- The OCR feature turned a command-line form into a real investigative tool
- Batch scanning turned it from a single-email checker into something that could actually be used in a security workflow
- Auto report saving added the documentation side that real SOC analysts need

---

## Future Features

As the project grew I kept thinking of things to add next. Here's what was on the roadmap:

**High Priority**

- **PDF Report Export** — Save each scan as a formatted PDF instead of just a `.txt` file, matching the documentation style of real security tools
- **Link Expander** — Automatically check if any URLs in the email are shortened links like `bit.ly` or `tinyurl.com` and flag them as suspicious since they hide the real destination
- **Confidence Percentage** — Show a percentage like `87% likely phishing` alongside the score for a more intuitive read

**Medium Priority**

- **Email Header Analyzer** — Paste raw email headers and check if the `Reply-To` address matches the `From` address, a classic phishing trick that most users never notice
- **HaveIBeenPwned Integration** — Check sender domains against known breach databases using the HaveIBeenPwned API
- **GUI Interface** — Build a simple desktop interface using `tkinter` so non-technical users could run the tool without opening a terminal

**Nice to Have**

- **Language Detection** — Flag emails written in unusual languages or with poor grammar, both common signs of phishing
- **Automatic OCR Parsing** — Automatically extract sender name, email, and subject from the OCR text instead of asking the user to type them in manually

---

## Technologies Used

- **Python 3.9**
- **pytesseract** — OCR text extraction from screenshots
- **Pillow** — Image processing for OCR
- **colorama** — Cross-platform color coded terminal output
- **csv** — Built-in Python module for batch CSV scanning
- **re** — Built-in Python module for URL extraction using regex
- **datetime** — Built-in Python module for timestamped report saving
- **platform** — Built-in Python module for cross-platform OS detection

---

## Project Structure

```
phishing-email-analyzer/
├── analyzer.py          # Main tool
├── test_emails.csv      # Sample batch scan file
├── reports/             # Auto-generated scan reports (created on first run)
├── images/              # Screenshots for README
│   ├── menu.png
│   ├── manual_scan.png
│   ├── ocr_scan.png
│   ├── email_screenshot.png
│   ├── batch_scan.png
│   └── report_sample.png
└── README.md
```

---

## Author

**Kevin Hinojo**
UCF B.S. Information Technology — Expected August 2026
[LinkedIn](https://www.linkedin.com/in/kevinhinojo)

---

## Disclaimer

This tool is built for educational and portfolio purposes. It is intended to demonstrate phishing detection techniques and SOC triage workflows. Always use responsibly and only on emails you have permission to analyze.
