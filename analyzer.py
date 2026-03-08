import re
import os
import csv
import platform
import pytesseract
from PIL import Image
from datetime import datetime
from colorama import init, Fore, Style

# Initialize colorama
init(autoreset=True)

# Cross-platform tesseract and screenshot path
if platform.system() == "Windows":
    pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'
    screenshot_path = os.path.expanduser(r"~\Desktop\email_screenshot.png")
else:
    pytesseract.pytesseract.tesseract_cmd = '/opt/homebrew/bin/tesseract'
    screenshot_path = os.path.expanduser("~/Desktop/email_screenshot.png")

# ============================================================
#               PHISHING EMAIL ANALYZER
#         With OCR Screen Capture Integration
#              Cross-Platform: Mac & Windows
#                 Batch CSV Scanning
#                 Auto Report Saving
#                 Color Coded Output
# ============================================================

def color_flag(flag):
    if "[CRITICAL]" in flag:
        return Fore.RED + flag
    elif "[ALERT]" in flag:
        return Fore.YELLOW + flag
    elif "[WARNING]" in flag:
        return Fore.YELLOW + flag
    elif "[CLEAN]" in flag:
        return Fore.GREEN + flag
    else:
        return flag

def color_verdict(verdict):
    if "CRITICAL" in verdict:
        return Fore.RED + Style.BRIGHT + verdict
    elif "HIGH" in verdict:
        return Fore.RED + verdict
    elif "MEDIUM" in verdict:
        return Fore.YELLOW + verdict
    elif "LOW" in verdict:
        return Fore.GREEN + verdict
    return verdict

def save_report(content, report_type="single"):
    timestamp   = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename    = f"scan_report_{timestamp}.txt"
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")

    os.makedirs(reports_dir, exist_ok=True)
    filepath = os.path.join(reports_dir, filename)

    with open(filepath, 'w') as f:
        f.write(content)

    print(Fore.CYAN + f"\n[REPORT]   Scan report saved to: reports/{filename}")
    return filepath

def build_single_report(sender, sender_email, subject, score, verdict, advice, flags, urls):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []
    lines.append("=" * 55)
    lines.append("          PHISHING EMAIL ANALYZER")
    lines.append("          Scan Report")
    lines.append("=" * 55)
    lines.append(f"  Date & Time:    {timestamp}")
    lines.append(f"  Sender Name:    {sender}")
    lines.append(f"  Sender Email:   {sender_email}")
    lines.append(f"  Subject:        {subject}")
    lines.append("-" * 55)
    lines.append("  FLAGS DETECTED:")
    for flag in flags:
        lines.append(f"    {flag}")
    if urls:
        lines.append("-" * 55)
        lines.append("  URLS FOUND:")
        for url in urls:
            lines.append(f"    {url}")
    lines.append("-" * 55)
    lines.append(f"  PHISHING RISK SCORE: {score}")
    lines.append(f"  VERDICT:             {verdict}")
    lines.append(f"  ADVICE:              {advice}")
    lines.append("=" * 55)
    return "\n".join(lines)

def build_batch_report(results, total):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    critical  = [r for r in results if r['verdict'] == "CRITICAL RISK"]
    high      = [r for r in results if r['verdict'] == "HIGH RISK"]
    medium    = [r for r in results if r['verdict'] == "MEDIUM RISK"]
    low       = [r for r in results if r['verdict'] == "LOW RISK"]

    lines = []
    lines.append("=" * 55)
    lines.append("          PHISHING EMAIL ANALYZER")
    lines.append("          Batch Scan Report")
    lines.append("=" * 55)
    lines.append(f"  Date & Time:           {timestamp}")
    lines.append(f"  Total Emails Scanned:  {total}")
    lines.append(f"  CRITICAL RISK:         {len(critical)}")
    lines.append(f"  HIGH RISK:             {len(high)}")
    lines.append(f"  MEDIUM RISK:           {len(medium)}")
    lines.append(f"  LOW RISK:              {len(low)}")
    lines.append("-" * 55)
    lines.append("  RESULTS BY RISK (highest first):")
    lines.append("-" * 55)

    results_sorted = sorted(results, key=lambda x: -x['score'])
    for r in results_sorted:
        lines.append(f"  #{r['num']}  Score:{r['score']:<4} {r['verdict']:<15} — {r['sender']}")

    if critical:
        lines.append("=" * 55)
        lines.append("  CRITICAL EMAILS — INVESTIGATE IMMEDIATELY:")
        lines.append("=" * 55)
        for r in critical:
            lines.append(f"  #{r['num']}  {r['sender']} — {r['subject']}")

    lines.append("=" * 55)
    return "\n".join(lines)

def ocr_capture():
    print("\nOCR INSTRUCTIONS:")
    print("  STEP 1  — Rename your screenshot to 'email_screenshot.png'")
    print("            before saving it to your Desktop")
    print("-" * 55)
    print("  Mac     — Press Cmd + Shift + 4, drag to select email")
    print("            Screenshot saves to Desktop automatically")
    print("            Rename it to 'email_screenshot.png'")
    print("-" * 55)
    print("  Windows — Press Win + Shift + S, drag to select email")
    print("            Save to Desktop as 'email_screenshot.png'")
    print("-" * 55)

    input("\nPress Enter when your screenshot is ready...")

    try:
        image = Image.open(screenshot_path)
        print(Fore.CYAN + "\n[SCANNING]  Reading email from screenshot...")
        text = pytesseract.image_to_string(image)
        if text.strip():
            print(Fore.GREEN + "[SUCCESS]   Text extracted from screenshot!")
            return text
        else:
            print(Fore.RED + "[ERROR]     No text found in screenshot.")
            return None
    except FileNotFoundError:
        print(Fore.RED + "[ERROR]     Screenshot not found on Desktop.")
        print(Fore.RED + "            Make sure it is saved as 'email_screenshot.png'")
        return None

def analyze(sender, sender_email, subject, body, silent=False):
    score = 0
    flags = []

    # --- SENDER ANALYSIS ---
    sender_domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""

    legitimate_domains = [
        "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
        "apple.com", "microsoft.com", "paypal.com", "amazon.com",
        "netflix.com", "bankofamerica.com", "chase.com", "wellsfargo.com",
        "google.com", "facebook.com", "instagram.com", "twitter.com",
        "linkedin.com", "github.com", "fedex.com", "ups.com",
        "irs.gov", "ucf.edu"
    ]

    suspicious_keywords = [
        "paypa1", "amaz0n", "micros0ft", "app1e", "netfl1x",
        "secure", "verify", "account", "login", "update", "bank"
    ]

    if sender_domain and sender_domain not in legitimate_domains:
        score += 1
        flags.append(f"[WARNING]  Sender domain '{sender_domain}' is not a known legitimate domain")

    for keyword in suspicious_keywords:
        if keyword in sender_domain:
            score += 2
            flags.append(f"[ALERT]    Sender domain contains suspicious keyword: '{keyword}'")

    # --- URGENCY DETECTOR ---
    urgency_keywords = [
        "urgent", "immediately", "account suspended", "verify now",
        "click here", "confirm your", "unusual activity", "limited time",
        "act now", "your account has been", "suspended", "unauthorized",
        "won", "winner", "congratulations", "free", "prize",
        "password", "expired", "update your", "validate"
    ]

    subject_lower = subject.lower()
    body_lower    = body.lower()

    for keyword in urgency_keywords:
        if keyword in subject_lower:
            score += 2
            flags.append(f"[ALERT]    Urgency keyword found in subject: '{keyword}'")
        if keyword in body_lower:
            score += 1
            flags.append(f"[WARNING]  Urgency keyword found in body: '{keyword}'")

    # --- URL EXTRACTOR ---
    urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', body)

    if urls:
        if not silent:
            print(Fore.YELLOW + f"\n[URLS FOUND] Links extracted from email:")
            for url in urls:
                print(Fore.YELLOW + f"   {url}")
        score += len(urls)
        flags.append(f"[WARNING]  {len(urls)} URL(s) found — verify each one carefully")
    else:
        flags.append("[CLEAN]    No URLs found in email body")

    # --- SPOOFING DETECTOR ---
    common_brands = [
        "paypal", "amazon", "apple", "microsoft", "netflix",
        "google", "facebook", "instagram", "twitter", "bank",
        "chase", "wellsfargo", "irs", "fedex", "ups"
    ]

    for brand in common_brands:
        if brand in sender_email.lower() and sender_domain not in legitimate_domains:
            score += 3
            flags.append(f"[CRITICAL] SPOOFING DETECTED — claims to be '{brand}' but domain is not legitimate")
        if brand in subject_lower or brand in body_lower:
            if sender_domain not in legitimate_domains:
                score += 1
                flags.append(f"[WARNING]  Email mentions '{brand}' but sender is not from their official domain")

    # --- DISPLAY NAME MISMATCH ---
    for brand in common_brands:
        if brand in sender.lower() and brand not in sender_domain:
            score += 2
            flags.append(f"[CRITICAL] Display name '{sender}' does not match sender domain '{sender_domain}'")

    # --- VERDICT ---
    if score == 0:
        verdict = "LOW RISK"
        advice  = "No major red flags detected. Always stay cautious."
    elif score <= 3:
        verdict = "MEDIUM RISK"
        advice  = "Some suspicious elements found. Do not click any links."
    elif score <= 6:
        verdict = "HIGH RISK"
        advice  = "Multiple red flags detected. Do not reply or click anything."
    else:
        verdict = "CRITICAL RISK"
        advice  = "Do not interact with this email. Report it immediately."

    if not silent:
        print("\n" + "=" * 55)
        print("              ANALYSIS RESULTS")
        print("=" * 55)
        if flags:
            print("\nFLAGS DETECTED:")
            for flag in flags:
                print(f"   {color_flag(flag)}")
        else:
            print(Fore.GREEN + "\nNo suspicious flags detected.")
        print(f"\nPHISHING RISK SCORE: {Fore.CYAN + Style.BRIGHT}{score}")
        print("-" * 55)
        print(f"\nVERDICT: {color_verdict(verdict)}")
        print(f"ADVICE:  {advice}")
        print("\n" + "=" * 55)

        report = build_single_report(sender, sender_email, subject, score, verdict, advice, flags, urls)
        save_report(report)

    return score, verdict, flags

def batch_scan(filepath):
    print("\n" + "=" * 55)
    print("              BATCH SCAN STARTED")
    print("=" * 55)

    if not os.path.exists(filepath):
        print(Fore.RED + f"[ERROR]    File not found: {filepath}")
        return

    results = []

    try:
        with open(filepath, newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            emails = list(reader)

        print(Fore.CYAN + f"\n[INFO]     Found {len(emails)} emails to scan...")
        print("-" * 55)

        for i, row in enumerate(emails, 1):
            sender       = row.get('sender_name', '')
            sender_email = row.get('sender_email', '')
            subject      = row.get('subject', '')
            body         = row.get('body', '')

            score, verdict, flags = analyze(sender, sender_email, subject, body, silent=True)
            results.append({
                'num':     i,
                'sender':  sender,
                'subject': subject,
                'score':   score,
                'verdict': verdict
            })

            print(f"  [{i}/{len(emails)}] Scanned: {sender[:25]:<25} — {color_verdict(verdict)}")

    except Exception as e:
        print(Fore.RED + f"[ERROR]    Could not read CSV file: {e}")
        return

    # --- BATCH SUMMARY ---
    critical = [r for r in results if r['verdict'] == "CRITICAL RISK"]
    high     = [r for r in results if r['verdict'] == "HIGH RISK"]
    medium   = [r for r in results if r['verdict'] == "MEDIUM RISK"]
    low      = [r for r in results if r['verdict'] == "LOW RISK"]

    results_sorted = sorted(results, key=lambda x: -x['score'])

    print("\n" + "=" * 55)
    print("              BATCH SCAN SUMMARY")
    print("=" * 55)
    print(f"\n  Total Emails Scanned:  {Fore.CYAN}{len(results)}")
    print(f"  CRITICAL RISK:         {Fore.RED}{len(critical)}")
    print(f"  HIGH RISK:             {Fore.RED}{len(high)}")
    print(f"  MEDIUM RISK:           {Fore.YELLOW}{len(medium)}")
    print(f"  LOW RISK:              {Fore.GREEN}{len(low)}")
    print("\n" + "-" * 55)
    print("  RESULTS BY RISK (highest first):")
    print("-" * 55)

    for r in results_sorted:
        print(f"  #{r['num']}  Score:{r['score']:<4} {color_verdict(r['verdict']):<15} — {r['sender']}")

    if critical:
        print("\n" + Fore.RED + "=" * 55)
        print(Fore.RED + "  CRITICAL EMAILS — INVESTIGATE IMMEDIATELY:")
        print(Fore.RED + "=" * 55)
        for r in critical:
            print(Fore.RED + f"  #{r['num']}  {r['sender']} — {r['subject']}")

    print("\n" + "=" * 55)

    report = build_batch_report(results, len(results))
    save_report(report, report_type="batch")

# ============================================================
#                        MAIN MENU
# ============================================================

def main_menu():
    system = "macOS" if platform.system() == "Darwin" else platform.system()

    while True:
        print("\n" + "=" * 55)
        print("          PHISHING EMAIL ANALYZER")
        print(f"          You are running on: {Fore.CYAN}{system}")
        print(Style.RESET_ALL + "=" * 55)
        print("\nSelect input method:")
        print("  [1] Manual Input  (type email details)")
        print("  [2] OCR Scan      (screenshot email on screen)")
        print("  [3] Batch Scan    (scan a CSV file of emails)")
        print("  [4] Exit")

        choice = input("\nEnter choice (1, 2, 3, or 4): ")

        if choice == "1":
            print("\n" + "-" * 55)
            sender       = input("Sender Name:    ")
            sender_email = input("Sender Email:   ")
            subject      = input("Subject Line:   ")
            body         = input("Email Body:     ")
            print("-" * 55)
            analyze(sender, sender_email, subject, body)

        elif choice == "2":
            extracted_text = ocr_capture()
            if extracted_text:
                print("\n" + "-" * 55)
                print("OCR text extracted. Please confirm the details:")
                print("-" * 55)
                sender       = input("Sender Name:    ")
                sender_email = input("Sender Email:   ")
                subject      = input("Subject Line:   ")
                print("-" * 55)
                analyze(sender, sender_email, subject, extracted_text)

        elif choice == "3":
            filepath = input("\nEnter CSV file path (or press Enter for 'test_emails.csv'): ").strip()
            if filepath == "":
                filepath = "test_emails.csv"
            batch_scan(filepath)

        elif choice == "4":
            print(Fore.CYAN + "\nGoodbye!\n")
            break

        else:
            print(Fore.RED + "Invalid choice. Please enter 1, 2, 3, or 4.")

main_menu()