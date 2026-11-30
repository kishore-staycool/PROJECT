"""
One-off fix: your data/idps.db row has low_enabled=0 (the old default).
Editing auth_service.py's default only affects brand-new accounts -- it
does NOT retroactively change a row that already exists. This sets
low_enabled=1 on your existing account so PortScan alerts (which land
at dashboard LOW severity) finally pass get_incident_recipient().

Run this from inside CHIPI_IDPS_Final (same folder as app.py / data/idps.db),
with app.py NOT running (stop it first, SQLite can lock otherwise).
"""
import sqlite3
from pathlib import Path

DB_PATH = Path("data/idps.db")

if not DB_PATH.exists():
    print(f"NOT FOUND: {DB_PATH.resolve()} -- run this from inside CHIPI_IDPS_Final")
    raise SystemExit(1)

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row

before = conn.execute("SELECT * FROM notification_preferences").fetchall()
print("Before:")
for row in before:
    print(dict(row))

conn.execute("UPDATE notification_preferences SET low_enabled = 1")
conn.commit()

after = conn.execute("SELECT * FROM notification_preferences").fetchall()
print("\nAfter:")
for row in after:
    print(dict(row))

conn.close()
print("\nDONE -- low_enabled is now 1 for every account in this database.")