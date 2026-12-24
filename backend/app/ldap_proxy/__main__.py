"""Entry point: python -m app.ldap_proxy"""
import asyncio
import logging
import signal
import sys
import time

from sqlalchemy import inspect

from ..config import get_settings
from ..db import engine
from .server import ProxyConfigError, ProxyServer, config_from_settings

log = logging.getLogger("openmfa.ldap_proxy")

SCHEMA_WAIT_SECONDS = 120
SCHEMA_POLL_SECONDS = 2


def wait_for_schema() -> bool:
    """The API container runs the migrations. Wait until the ldap_apps table exists (migration 0010 or later)."""
    deadline = time.monotonic() + SCHEMA_WAIT_SECONDS
    while True:
        try:
            if inspect(engine).has_table("ldap_apps"):
                return True
        except Exception as e:  # noqa: BLE001 - the database may still be starting
            log.info("waiting for the database: %s", type(e).__name__)
        if time.monotonic() >= deadline:
            return False
        time.sleep(SCHEMA_POLL_SECONDS)


async def _serve(server: ProxyServer) -> None:
    await server.start()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    serving = asyncio.create_task(server.serve_forever())
    waiting = asyncio.create_task(stop.wait())
    await asyncio.wait({serving, waiting}, return_when=asyncio.FIRST_COMPLETED)
    await server.stop()
    for t in (serving, waiting):
        t.cancel()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if not wait_for_schema():
        log.error("The database schema is not ready (no ldap_apps table after %d s). Start the API container first so it can run migrations.",
                  SCHEMA_WAIT_SECONDS)
        return 1
    settings = get_settings()
    cfg = config_from_settings(settings)
    if settings.secret_key.startswith("change-me"):
        log.warning("OPENMFA_SECRET_KEY is using the default. Set it before production use.")
    server = ProxyServer(cfg)
    try:
        asyncio.run(_serve(server))
    except ProxyConfigError as e:
        log.error("LDAP proxy configuration error: %s", e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
