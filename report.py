"""
pyav/report.py — JSON report generator
"""
import json
from dataclasses import asdict

def generate_report(results, out_file="scan_report.json"):
    data = [asdict(r) for r in results]
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[+] Report saved to {out_file}")
