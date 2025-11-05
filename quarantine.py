"""
pyav/quarantine.py — File quarantine handler
"""
import shutil
import time
from pathlib import Path
from utils import safe_makedirs

def quarantine_file(path: str, quarantine_dir="quarantine") -> str:
    safe_makedirs(quarantine_dir)
    src = Path(path)
    if not src.exists():
        raise FileNotFoundError(path)
    dest = Path(quarantine_dir) / (src.name + "_" + time.strftime("%Y%m%d-%H%M%S"))
    shutil.move(str(src), str(dest))
    return str(dest)
