"""
pyav/signatures.py — Signature database management
"""
import json
import time
from pathlib import Path

class SignatureDB:
    def __init__(self, path="signatures.json"):
        self.path = Path(path)
        self.sigs = {}
        self._load()

    def _load(self):
        if self.path.exists():
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    self.sigs = json.load(f)
            except Exception:
                print(f"[!] Could not read signature DB {self.path}")
                self.sigs = {}

    def save(self):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.sigs, f, indent=2)

    def add(self, sha256: str, meta=None):
        meta = meta or {}
        meta.setdefault("added_at", time.strftime("%Y-%m-%d %H:%M:%S"))
        self.sigs[sha256] = meta
        self.save()

    def remove(self, sha256: str):
        if sha256 in self.sigs:
            del self.sigs[sha256]
            self.save()

    def lookup(self, sha256: str):
        return self.sigs.get(sha256)
