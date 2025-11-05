#!/usr/bin/env python3
"""
pyav/main.py — Entry point for the Python antivirus application
"""

import argparse
from signatures import SignatureDB
from scanner import scan_paths
from quarantine import quarantine_file
from report import generate_report

DEFAULT_QUARANTINE = "quarantine"
REPORT_FILE = "scan_report.json"

def cmd_scan(args):
    sigdb = SignatureDB(args.signatures)
    results = scan_paths(args.targets, sigdb, workers=args.workers, entropy_threshold=args.entropy, follow_symlinks=args.follow_symlinks)

    if args.quarantine:
        for r in results:
            if r.verdict == "infected" or (args.quarantine_suspicious and r.verdict == "suspicious"):
                try:
                    dest = quarantine_file(r.path, args.quarantine_dir)
                    print(f"[QUARANTINE] Moved {r.path} -> {dest}")
                except Exception as e:
                    print(f"[!] Failed to quarantine {r.path}: {e}")

    generate_report(results, args.report)

def cmd_add_signature(args):
    from utils import sha256_file
    sigdb = SignatureDB(args.signatures)
    h = sha256_file(args.file)
    meta = {"source": args.source or "manual", "note": args.note or ""}
    sigdb.add(h, meta)
    print(f"[+] Added signature {h} from {args.file}")

def cmd_list_sigs(args):
    sigdb = SignatureDB(args.signatures)
    print(f"Signatures in {sigdb.path}:")
    for h, meta in sigdb.sigs.items():
        print(h, meta)

def cmd_remove_sig(args):
    sigdb = SignatureDB(args.signatures)
    if args.sha256 in sigdb.sigs:
        sigdb.remove(args.sha256)
        print(f"[+] Removed {args.sha256}")
    else:
        print("[!] Signature not found.")

def main():
    p = argparse.ArgumentParser(prog="pyav", description="Simple Python antivirus scanner")
    p.add_argument("--signatures", default="signatures.json", help="Signature DB JSON path")
    p.add_argument("--workers", type=int, default=8, help="Worker threads for scanning")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Scan files/directories")
    s.add_argument("targets", nargs="+", help="Files or directories to scan")
    s.add_argument("--entropy", type=float, default=7.5, help="Entropy threshold")
    s.add_argument("--quarantine", action="store_true", help="Move infected/suspicious files")
    s.add_argument("--quarantine-suspicious", action="store_true", help="Also quarantine suspicious files")
    s.add_argument("--quarantine-dir", default=DEFAULT_QUARANTINE, help="Quarantine folder")
    s.add_argument("--report", default=REPORT_FILE, help="Output report JSON file")
    s.add_argument("--follow-symlinks", action="store_true")

    a = sub.add_parser("add-sig", help="Add a new signature")
    a.add_argument("file")
    a.add_argument("--source", default=None)
    a.add_argument("--note", default=None)

    ls = sub.add_parser("list-sigs", help="List all signatures")

    rm = sub.add_parser("remove-sig", help="Remove signature by SHA256")
    rm.add_argument("sha256")

    args = p.parse_args()

    if args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "add-sig":
        cmd_add_signature(args)
    elif args.cmd == "list-sigs":
        cmd_list_sigs(args)
    elif args.cmd == "remove-sig":
        cmd_remove_sig(args)

if __name__ == "__main__":
    main()
