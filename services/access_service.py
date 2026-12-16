"""Контроль доступа: роли (декоратор) и принадлежность записи (владелец/исполнитель)."""
from functools import wraps

from flask import abort, request
from flask_login import current_user, login_required
from sqlalchemy import or_, select

from extensions import db
from models import Client, Order
from services import audit_service


def role_required(*roles):
    """Пускает только указанные роли; остальным - 403 и запись в журнал."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if current_user.role not in roles:
                audit_service.log("access_denied", "route", fields=[request.path])
                db.session.commit()
                abort(403)
            return view(*args, **kwargs)
        return login_required(wrapper)
    return decorator


def visible_orders_query(user):
    """Запрос заказов, видимых роли (матрица доступа, таблица 2.1)."""
    q = select(Order)
    if user.role == "client":
        q = q.join(Client, Order.client_id == Client.id).where(Client.user_id == user.id)
    elif user.role == "tailor":
        q = q.where(or_(Order.tailor_id == user.id, Order.tailor_id.is_(None)))
    return q.order_by(Order.id.desc())


def get_order_for(user, order_id):
    """Возвращает заказ, если он доступен пользователю; иначе 404 (не раскрываем существование)."""
    order = db.session.get(Order, order_id)
    allowed = order is not None and (
        user.role == "admin"
        or (user.role == "client" and order.client.user_id == user.id)
        or (user.role == "tailor" and order.tailor_id in (None, user.id))
    )
    if not allowed:
        audit_service.log("access_denied", "order", order_id)
        db.session.commit()
        abort(404)
    return order


def get_client_for_measurements(user, client_id):
    """Мерки: клиент - свои; портной - клиентов своих заказов; админ - никогда."""
    client = db.session.get(Client, client_id)
    allowed = False
    if client is not None:
        if user.role == "client":
            allowed = client.user_id == user.id
        elif user.role == "tailor":
            allowed = db.session.scalar(
                select(Order.id).where(Order.client_id == client.id, Order.tailor_id == user.id).limit(1)
            ) is not None
    if not allowed:
        audit_service.log("access_denied", "client", client_id)
        db.session.commit()
        abort(404)
    return client
