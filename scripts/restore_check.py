"""Validate a SQLite backup and create a NEW restore candidate, never overwrite live data.
Restore the separately backed-up encryption key/archives alongside it when deploying.
"""
import argparse
import sqlite3
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('backup');p.add_argument('destination');a=p.parse_args()
source=Path(a.backup).resolve();dest=Path(a.destination).resolve()
if not source.is_file() or dest.exists() or dest==source:p.error('Use an existing backup and a new destination.')
with sqlite3.connect('file:'+source.as_posix()+'?mode=ro',uri=True) as db:
    if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise SystemExit('Backup integrity check failed.')
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'users','records','events','configuration'}<=tables:raise SystemExit('Not a complete CloudShield database.')
    with dest.open('xb'):pass
    dest.chmod(0o600)
    with sqlite3.connect(dest) as restored:db.backup(restored)
print('Validated restore candidate:',dest)
