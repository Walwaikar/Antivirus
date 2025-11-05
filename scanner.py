"""
pyav/scanner.py — Scanning engine
"""
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from dataclasses import dataclass, asdict
from utils import sha256_file, file_entropy, is_pe_file, suspicious_extension, safe_makedirs
import threading
from signatures import SignatureDB

LOCK = threading.Lock()

@dataclass
class ScanResult:
    path: str
    sha256: str = None
    matched_signature: bool = False
    signature_meta: dict = None
    entropy: float = None
    is_pe: bool = None
    suspicious_ext: bool = None
    verdict: str = "clean"
    reason: str = None

def analyze_file(path: str, sigdb: SignatureDB, entropy_threshold: float = 7.5) -> ScanResult:
    res = ScanResult(path=path)
    try:
        res.sha256 = sha256_file(path)
        sig_meta = sigdb.lookup(res.sha256)
        res.signature_meta = sig_meta
        if sig_meta:
            res.matched_signature = True
            res.verdict = "infected"
            res.reason = f"Matched signature ({res.sha256})"
            return res

        res.entropy = file_entropy(path)
        res.is_pe = is_pe_file(path)
        res.suspicious_ext = suspicious_extension(path)

        if res.entropy and res.entropy >= entropy_threshold and (res.is_pe or res.suspicious_ext):
            res.verdict = "suspicious"
            res.reason = f"High entropy ({res.entropy:.2f}) and executable-like"
            return res

        if res.is_pe and not res.matched_signature:
            res.verdict = "suspicious"
            res.reason = "PE header present"
            return res

        return res
    except Exception as e:
        res.verdict = "suspicious"
        res.reason = f"Error analyzing: {e}"
        return res

def scan_paths(paths, sigdb: SignatureDB, workers=8, entropy_threshold=7.5, follow_symlinks=False):
    files_to_scan = []
    for p in paths:
        p = Path(p)
        if p.is_file():
            files_to_scan.append(str(p))
        elif p.is_dir():
            for root, _, files in os.walk(p, followlinks=follow_symlinks):
                for f in files:
                    files_to_scan.append(os.path.join(root, f))
        else:
            print(f"[!] Path not found: {p}")

    results = []
    safe_makedirs("quarantine")

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(analyze_file, f, sigdb, entropy_threshold): f for f in files_to_scan}
        for fut in as_completed(futures):
            fpath = futures[fut]
            try:
                res = fut.result()
            except Exception as e:
                res = ScanResult(path=fpath, verdict="suspicious", reason=str(e))
            results.append(res)
            with LOCK:
                print(f"[SCAN] {res.path} -> {res.verdict} ({res.reason or ''})")

    return results
