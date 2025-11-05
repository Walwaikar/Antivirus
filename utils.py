"""
pyav/utils.py — Common helper functions
"""
import hashlib
import os
from math import log2
from pathlib import Path
from collections import Counter

def sha256_file(path: str, chunk_size=65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()

def file_entropy(path: str, chunk_size=65536) -> float:
    counts = Counter()
    total = 0
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    ent = -sum((c/total) * log2(c/total) for c in counts.values())
    return ent

def is_pe_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except Exception:
        return False

def suspicious_extension(path: str) -> bool:
    suspicious = {".exe", ".dll", ".bat", ".vbs", ".js", ".scr", ".pif", ".com", ".msi"}
    return Path(path).suffix.lower() in suspicious

def safe_makedirs(p: str):
    Path(p).mkdir(parents=True, exist_ok=True)
