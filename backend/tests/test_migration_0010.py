"""Migration 0010 (ldap_apps) on a scratch SQLite database: upgrade, downgrade to 0009, upgrade again."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
COLUMNS = {"id", "name", "description", "enabled", "allowed_networks", "directory_id", "policy_id", "group_ids", "mfa_mode", "service_account_dns",
           "require_tls", "allow_search", "allow_user_search", "search_base_dn", "max_search_results", "created_at", "last_used_at"}


def _alembic(db: Path, *args: str) -> None:
    env = {**os.environ, "OPENMFA_DATABASE_URL": f"sqlite:///{db}"}
    code = "import sys; from alembic.config import main; main(argv=sys.argv[1:])"
    done = subprocess.run([sys.executable, "-c", code, "-c", str(BACKEND / "alembic.ini"), *args], cwd=BACKEND, env={**env, "PYTHONPATH": str(BACKEND)},
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr


def _tables(db: Path) -> set[str]:
    with sqlite3.connect(db) as c:
        return {r[0] for r in c.execute("select name from sqlite_master where type = 'table'")}


def _version(db: Path) -> str:
    with sqlite3.connect(db) as c:
        return c.execute("select version_num from alembic_version").fetchone()[0]


def test_upgrade_downgrade_upgrade(tmp_path):
    db = tmp_path / "scratch.db"
    _alembic(db, "upgrade", "0009")
    assert "ldap_apps" not in _tables(db) and _version(db) == "0009"

    _alembic(db, "upgrade", "0010")
    assert "ldap_apps" in _tables(db) and _version(db) == "0010"
    with sqlite3.connect(db) as c:
        assert {r[1] for r in c.execute("pragma table_info(ldap_apps)")} == COLUMNS
        # every non-null column that has a default gets a server default, so rows can be inserted with only the required fields
        c.execute("insert into ldap_apps (name, created_at) values ('minimal', '2026-01-01 00:00:00')")
        row = c.execute("select description, enabled, allowed_networks, group_ids, mfa_mode, service_account_dns, require_tls, allow_search, "
                        "allow_user_search, search_base_dn, max_search_results, directory_id from ldap_apps").fetchone()
        assert row == ("", 1, "[]", "[]", "append_or_push", "[]", 1, 1, 0, "", 1000, None)
        try:
            c.execute("insert into ldap_apps (name, created_at) values ('minimal', '2026-01-01 00:00:00')")
            raise AssertionError("the name must be unique")
        except sqlite3.IntegrityError:
            pass

    _alembic(db, "downgrade", "0009")
    assert "ldap_apps" not in _tables(db) and _version(db) == "0009"
    assert "oidc_logout_deliveries" in _tables(db)  # the earlier schema is untouched

    _alembic(db, "upgrade", "head")
    assert "ldap_apps" in _tables(db) and _version(db) == "0010"
