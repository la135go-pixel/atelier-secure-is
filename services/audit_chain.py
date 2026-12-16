"""Цепочка HMAC журнала аудита (чистые функции, без обращения к БД)."""
import hashlib
import hmac
import json
import os
from datetime import timezone

from dotenv import load_dotenv

load_dotenv()

GENESIS = "0" * 64  # prev_hmac первой записи


def ts_utc(ts) -> str:
    """Каноническая запись времени: UTC, микросекунды (не зависит от часового пояса сессии БД)."""
    if ts.tzinfo is None:  # драйвер/СУБД вернула naive-время — считаем его UTC
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds")


def compute(prev, ts, user_id, role, action, entity, entity_id, fields) -> str:
    """row_hmac = HMAC(K_audit, prev_hmac | поля записи, включая роль)."""
    key = bytes.fromhex(os.environ["HMAC_KEY_AUDIT"])
    body = "|".join([
        prev,
        ts_utc(ts),
        str(user_id or ""),
        role or "",
        action,
        entity or "",
        str(entity_id or ""),
        json.dumps(fields or [], ensure_ascii=False),
    ])
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
