import logging

from sqlalchemy.orm import Session

from .. import models as m

log = logging.getLogger("openmfa.audit")


def record(
    db: Session,
    category: str,
    action: str,
    *,
    result: str = "success",
    actor: str = "",
    actor_type: str = "system",
    username: str = "",
    method: str = "",
    source_ip: str = "",
    client: str = "",
    detail: str = "",
) -> None:
    ev = m.AuditEvent(
        category=category,
        action=action,
        result=result,
        actor=actor,
        actor_type=actor_type,
        username=username,
        method=method,
        source_ip=source_ip,
        client=client,
        detail=detail[:1000],
    )
    db.add(ev)
    log.info("%s %s %s actor=%s user=%s method=%s ip=%s %s", category, action, result, actor, username, method, source_ip, detail)
