"""Forward audit events to a syslog / SIEM collector (UDP, TCP, RFC 5424 or RFC 3164)."""
import logging
import logging.handlers
import socket
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from . import settings_store

_handler: logging.Handler | None = None
_audit_logger = logging.getLogger("openmfa.audit")


class Rfc5424Formatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        return f"1 {ts} {socket.gethostname()} openmfa - audit - {record.getMessage()}"


def apply(db: Session) -> None:
    """(Re)configure the syslog handler from settings. Safe to call repeatedly."""
    global _handler
    cfg = settings_store.get(db, "syslog")
    if _handler:
        _audit_logger.removeHandler(_handler)
        _handler.close()
        _handler = None
    if not cfg.get("enabled") or not cfg.get("host"):
        return
    sock = socket.SOCK_STREAM if cfg.get("protocol") == "tcp" else socket.SOCK_DGRAM
    try:
        h = logging.handlers.SysLogHandler(address=(cfg["host"], int(cfg.get("port") or 514)), facility=logging.handlers.SysLogHandler.LOG_AUTH, socktype=sock)
    except OSError as e:
        logging.getLogger("openmfa").error("syslog setup failed: %s", e)
        return
    if cfg.get("format") == "rfc5424":
        h.setFormatter(Rfc5424Formatter())
    else:
        h.setFormatter(logging.Formatter("openmfa: %(message)s"))
    h.setLevel(logging.INFO)
    _audit_logger.addHandler(h)
    _handler = h
