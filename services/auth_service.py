"""Аутентификация: Argon2id, блокировка после неудачных попыток, серверный реестр сессий."""
import uuid
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from flask import request, session
from flask_login import login_user, logout_user
from sqlalchemy import select, update

from config import SESSION_HOURS
from extensions import db
from models import User, UserSession, utcnow
from services import audit_service

MAX_ATTEMPTS = 5
LOCK_MINUTES = 15
MIN_PASSWORD = 15
MAX_PASSWORD = 128
# Одно сообщение для любой причины отказа: нельзя узнать, существует ли логин.
GENERIC_ERROR = "Неверный логин или пароль либо вход временно ограничен. Повторите попытку позже."

_ph = PasswordHasher(type=Type.ID)  # явно Argon2id
_DUMMY_HASH = _ph.hash("фиктивный-пароль-для-выравнивания-времени")


def _as_utc(dt):
    """Нормализует время из БД к aware UTC (SQLite/некоторые драйверы отдают naive)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def password_policy_error(password: str):
    """Длина важнее состава (NIST SP 800-63B-4): правил состава нет."""
    if len(password) < MIN_PASSWORD:
        return f"Пароль должен содержать не менее {MIN_PASSWORD} символов."
    if len(password) > MAX_PASSWORD:
        return f"Пароль не должен быть длиннее {MAX_PASSWORD} символов."
    return None


def _verify(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def authenticate(email: str, password: str):
    """Возвращает (user, None) при успехе или (None, сообщение_об_ошибке)."""
    email = (email or "").strip().lower()
    password = password or ""
    now = datetime.now(timezone.utc)
    user = db.session.execute(select(User).where(User.email == email)).scalar_one_or_none()

    if user is None:
        _verify(_DUMMY_HASH, password)          # то же время ответа, что и для существующего
        audit_service.log("login_failed", "user", fields=["unknown_email"], user_id=None, role="anon")
        db.session.commit()
        return None, GENERIC_ERROR

    locked_until = _as_utc(user.locked_until)
    if locked_until and locked_until > now:
        audit_service.log("login_blocked", "user", user.id, user_id=user.id, role=user.role)
        db.session.commit()
        return None, GENERIC_ERROR

    if not user.is_active or not _verify(user.password_hash, password):
        user.failed_attempts += 1
        if user.failed_attempts >= MAX_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            user.failed_attempts = 0
        audit_service.log("login_failed", "user", user.id, user_id=user.id, role=user.role)
        db.session.commit()
        return None, GENERIC_ERROR

    user.failed_attempts = 0
    user.locked_until = None
    if _ph.check_needs_rehash(user.password_hash):   # параметры хеша устарели
        user.password_hash = _ph.hash(password)
    audit_service.log("login", "user", user.id, user_id=user.id, role=user.role)
    db.session.commit()
    return user, None


def start_session(user):
    """Очищает старую сессию (защита от фиксации), создаёт запись в sessions и cookie."""
    session.clear()
    sid = uuid.uuid4()
    now = utcnow()
    db.session.add(UserSession(
        id=sid, user_id=user.id, created_at=now,
        expires_at=now + timedelta(hours=SESSION_HOURS), ip=request.remote_addr))
    db.session.commit()
    login_user(user)
    session["sid"] = str(sid)
    session.permanent = True


def end_session():
    sid = session.get("sid")
    if sid:
        try:
            db.session.execute(
                update(UserSession).where(UserSession.id == uuid.UUID(sid)).values(revoked=True))
            db.session.commit()
        except ValueError:
            db.session.rollback()
    logout_user()
    session.clear()


def load_user_with_session(user_id):
    """user_loader Flask-Login: пользователь валиден, только если сессия есть в БД, не отозвана и не истекла."""
    sid = session.get("sid")
    if not sid:
        return None
    try:
        sess = db.session.get(UserSession, uuid.UUID(sid))
    except ValueError:
        return None
    if (sess is None or sess.revoked or _as_utc(sess.expires_at) <= datetime.now(timezone.utc)
            or str(sess.user_id) != str(user_id)):
        return None
    user = db.session.get(User, int(user_id))
    return user if user is not None and user.is_active else None
