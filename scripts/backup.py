"""Consistent SQLite online backup; writes only a new local file."""
import argparse
import sqlite3
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('source')
p.add_argument('destination')
a=p.parse_args()
source=Path(a.source).resolve()
dest=Path(a.destination).resolve()
if not source.is_file() or source==dest or dest.exists():
    p.error('Source must exist and destination must be a new file.')
# Exclusive creation avoids overwriting a racing backup invocation.
with dest.open('xb'):pass
dest.chmod(0o600)
try:
    with sqlite3.connect('file:'+source.as_posix()+'?mode=ro',uri=True) as original, sqlite3.connect(dest) as backup:
        original.backup(backup)
        if backup.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise RuntimeError('Backup validation failed')
    print('Backup created:',dest)
except Exception:
    dest.unlink(missing_ok=True)
    raise
