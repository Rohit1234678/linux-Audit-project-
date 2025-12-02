Linux Hardening Audit Tool - RHEL 9
===================================

Files:
- linux_hardening_audit.py   : Main audit script (run as root)
- README.txt                 : This document
- remediation_plan.txt       : Template for fixes
- sample_report.html         : Example HTML layout
- commands_reference.pdf     : Commands used (English)
- report_auto_generated.pdf  : Sample PDF output

Run (on RHEL 9):
1) Ensure Python3 installed (Python 3.8+)
2) Optional: install chkrootkit and wkhtmltopdf for deeper checks and auto-PDF
   sudo dnf install -y chkrootkit wkhtmltopdf
3) Run the audit (as root):
   sudo python3 linux_hardening_audit.py --output report.html --json report.json
4) Outputs: report.html, report.json, and report.pdf (if wkhtmltopdf present)

Submission recommendation:
First form: linux_hardening_audit.py, README.txt, report.html
Second form: report.json, report.pdf, commands_reference.pdf, remediation_plan.txt

Notes:
- Script is non-destructive and reads system config. Use only on systems you own or have permission to test.
- For detailed remediation, review remediation_plan.txt and produce fix scripts if required.
