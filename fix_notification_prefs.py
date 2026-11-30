"""
One-off fix: your data/idps.db was already created with
medium_enabled=0, low_enabled=0 for your existing account. Editing
auth_service.py's defaults only affects brand-new databases/accounts --
it does NOT retroactively change a row that already exists. This script
updates your existing row directly so Medium-severity alerts (which is
what every DoS test has been) finally pass the check in
get_incident_recipient().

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

conn.execute(
    "UPDATE notification_preferences SET medium_enabled = 1"
)
conn.commit()

after = conn.execute("SELECT * FROM notification_preferences").fetchall()
print("\nAfter:")
for row in after:
    print(dict(row))

conn.close()
print("\nDONE -- medium_enabled is now 1 for every account in this database.")