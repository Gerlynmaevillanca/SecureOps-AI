"""Shared isolated SQLite for the test suite.

Import this FIRST in every test module (before app/database): it points
DATABASE_URL at one temp file so all test classes see a consistent schema,
and clears any stale file from a previous run.
"""
import os
import tempfile
from pathlib import Path

DB_PATH = Path(tempfile.gettempdir()) / "secureops_tests.db"
if DB_PATH.exists():
    try:
        DB_PATH.unlink()
    except OSError:
        pass


def use_shared_db():
    os.environ["DATABASE_URL"] = "sqlite:///" + str(DB_PATH)


use_shared_db()


def ready(appmod):
    """Ensure schema + at least one audit exist for endpoint tests."""
    import database
    use_shared_db()
    database.init_db()
    if database.latest_audit() is None:
        appmod.analyze_and_store(appmod.load_sample())
    return database
