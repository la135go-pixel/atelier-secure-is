"""Журнал аудита: запись событий и проверка цепочки HMAC."""
import hmac

from flask import has_request_context, request
from flask_login import current_user
from sqlalchemy import select, text

from extensions import db
from models import AuditLog, utcnow
from services import audit_chain


def log(action, entity, entity_id=None, fields=None, user_id=None, role=None):
    """Добавляет запись в ТЕКУЩУЮ транзакцию (commit выполняет вызывающий код).

    В fields передаются имена изменённых полей (и значения только нечувствительных
    полей). Мерки, телефоны и пароли в журнал не попадают.
    """
    if has_request_context() and current_user.is_authenticated:
        if user_id is None:
            user_id = int(current_user.get_id())
        if role is None:
            role = current_user.role

    # Один писатель за раз: без блокировки две транзакции получили бы один prev_hmac.
    # Блокировка транзакционная и есть только в PostgreSQL (в тестах на SQLite пропускаем).
    bind = db.session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.session.execute(text("SELECT pg_advisory_xact_lock(7001)"))
    last = db.session.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev = last.row_hmac if last else audit_chain.GENESIS

    ts = utcnow()
    row = audit_chain.compute(prev, ts, user_id, role, action, entity, entity_id, fields)
    db.session.add(AuditLog(
        ts=ts, user_id=user_id, role=role, action=action, entity=entity,
        entity_id=entity_id, changed_fields=fields,
        ip=request.remote_addr if has_request_context() else None,
        prev_hmac=prev, row_hmac=row,
    ))
    db.session.flush()


def verify_chain():
    """Проверяет всю цепочку. Возвращает (ok, число_записей, id_разрыва, последний_hmac)."""
    prev = audit_chain.GENESIS
    count = 0
    rows = db.session.execute(select(AuditLog).order_by(AuditLog.id)).scalars()
    for r in rows:
        expected = audit_chain.compute(
            prev, r.ts, r.user_id, r.role, r.action, r.entity, r.entity_id, r.changed_fields)
        if r.prev_hmac != prev or not hmac.compare_digest(expected, r.row_hmac):
            return False, count, r.id, prev
        prev = r.row_hmac
        count += 1
    return True, count, None, prev
