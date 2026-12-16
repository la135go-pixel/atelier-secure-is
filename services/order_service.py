"""Бизнес-правила заказов: переходы статусов (таблица 2.2) и оплата."""
from decimal import Decimal

from sqlalchemy import func, select

from extensions import db
from models import Order, Payment
from services import audit_service

STATUSES = ["принят", "в работе", "примерка", "готов", "выдан", "отменён"]

# (из статуса, в статус) -> роли, которым переход разрешён
FLOW = {
    ("принят", "в работе"): {"tailor"},
    ("в работе", "примерка"): {"tailor"},
    ("примерка", "в работе"): {"tailor"},
    ("примерка", "готов"): {"tailor"},
    ("готов", "выдан"): {"tailor"},
    ("принят", "отменён"): {"client", "tailor", "admin"},
}


def lock_order(order_id):
    """Загружает заказ с блокировкой строки (SELECT ... FOR UPDATE) и свежими данными."""
    stmt = (select(Order).where(Order.id == order_id)
            .with_for_update().execution_options(populate_existing=True))
    return db.session.execute(stmt).scalar_one()


def paid_sum(order_id) -> Decimal:
    total = db.session.scalar(
        select(func.coalesce(func.sum(Payment.amount), 0)).where(Payment.order_id == order_id)
    )
    if total is None:
        return Decimal("0")
    return total if isinstance(total, Decimal) else Decimal(str(total))


def allowed_targets(order, user):
    """Статусы, в которые пользователь может перевести заказ (для кнопок в шаблоне)."""
    if user.role == "admin":
        return [s for s in STATUSES if s != order.status]
    return [to for (frm, to), roles in FLOW.items() if frm == order.status and user.role in roles]


def assign(order, user):
    """Портной берёт новый заказ себе."""
    order = lock_order(order.id)
    if user.role != "tailor" or order.tailor_id is not None or order.status != "принят":
        return "Заказ нельзя взять."
    order.tailor_id = user.id
    audit_service.log("assign", "order", order.id, ["tailor_id"])
    return None


def change_status(order, new_status, user, reason=None):
    """Меняет статус. Возвращает текст ошибки или None."""
    order = lock_order(order.id)
    old = order.status
    if new_status not in STATUSES or new_status == old:
        return "Недопустимый статус."
    if user.role == "admin":
        if not reason or not reason.strip():
            return "Для изменения статуса администратором нужна причина."
    else:
        roles = FLOW.get((old, new_status))
        if not roles or user.role not in roles:
            return "Такой переход недоступен."
        if new_status == "в работе":
            if order.tailor_id != user.id:
                return "Сначала возьмите заказ."
            if order.measurement_id is None:
                return "Сначала введите мерки клиента."
        if new_status == "выдан" and paid_sum(order.id) < order.total_price:
            return "Заказ оплачен не полностью."
    order.status = new_status
    fields = [f"status: {old} -> {new_status}"]
    if reason and reason.strip():
        fields.append("reason: " + reason.strip()[:200])
    audit_service.log("status_change", "order", order.id, fields)
    return None


def add_payment(order, amount, method, user):
    """Принимает платёж (только назначенный портной). Возвращает текст ошибки или None."""
    order = lock_order(order.id)
    if user.role != "tailor" or order.tailor_id != user.id:
        return "Оплату может принимать только назначенный портной."
    if method not in ("cash", "card"):
        return "Неизвестный способ оплаты."
    if not isinstance(amount, Decimal) or not amount.is_finite():
        return "Некорректная сумма платежа."
    left = order.total_price - paid_sum(order.id)
    if order.status in ("отменён", "выдан") or amount <= 0 or amount > left:
        return "Некорректная сумма или статус заказа."
    kind = "final" if amount == left else "prepayment"
    db.session.add(Payment(order_id=order.id, amount=amount, kind=kind, method=method,
                           accepted_by=user.id))
    db.session.flush()
    audit_service.log("payment", "order", order.id, [f"amount: {amount}", f"kind: {kind}"])
    return None
