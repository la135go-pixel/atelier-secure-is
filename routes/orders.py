"""Заказы и платежи."""
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select

from extensions import db
from models import Client, Fabric, Measurement, Order
from services import audit_service, order_service, pricing
from services.access_service import get_order_for, role_required, visible_orders_query

bp = Blueprint("orders", __name__)


@bp.route("/orders")
@role_required("client", "tailor", "admin")
def list_orders():
    stmt = visible_orders_query(current_user)
    status = request.args.get("status", "").strip()
    if status in order_service.STATUSES:
        stmt = stmt.where(Order.status == status)
    page = request.args.get("page", 1, type=int)
    pagination = db.paginate(stmt, page=page, per_page=50, error_out=False)
    return render_template("orders.html", pagination=pagination, status=status,
                           statuses=order_service.STATUSES)


@bp.route("/orders/<int:order_id>")
@role_required("client", "tailor", "admin")
def view_order(order_id):
    order = get_order_for(current_user, order_id)
    paid = order_service.paid_sum(order.id)
    return render_template("order.html", order=order, paid=paid,
                           targets=order_service.allowed_targets(order, current_user))


@bp.route("/orders/new", methods=["GET", "POST"])
@role_required("client", "tailor")
def new_order():
    fabrics = db.session.scalars(select(Fabric).order_by(Fabric.name)).all()
    clients = []
    if current_user.role == "tailor":
        clients = db.session.scalars(select(Client).order_by(Client.full_name).limit(500)).all()
    error = None
    if request.method == "POST":
        garment = request.form.get("garment", "")
        comment = request.form.get("comment", "").strip()[:500]
        fabric_id = request.form.get("fabric_id", type=int) or 0
        try:
            meters = Decimal(request.form.get("meters", "").replace(",", ".")).quantize(Decimal("0.01"))
            meters_ok = meters.is_finite() and Decimal("0.50") <= meters <= Decimal("20.00")
        except InvalidOperation:
            meters, meters_ok = None, False
        if current_user.role == "client":
            client = current_user.client
        else:
            client = db.session.get(Client, request.form.get("client_id", type=int) or 0)
        if garment not in pricing.WORK_COST or client is None or not meters_ok:
            error = "Проверьте изделие, ткань, расход и клиента."
        else:
            # Строка ткани блокируется до конца транзакции: проверка остатка и списание атомарны.
            fabric = db.session.scalar(
                select(Fabric).where(Fabric.id == fabric_id).with_for_update()
            )
            if fabric is None:
                error = "Проверьте изделие, ткань, расход и клиента."
            elif fabric.stock_m < meters:
                error = "Недостаточно ткани на складе."
            else:
                fabric.stock_m -= meters
                last = db.session.scalar(select(Measurement.id).where(
                    Measurement.client_id == client.id).order_by(Measurement.taken_at.desc()).limit(1))
                # Стоимость считает сервер; значение из формы (если пришло) игнорируется.
                order = Order(
                    client_id=client.id, fabric_id=fabric.id, measurement_id=last,
                    garment=garment, comment=comment, meters=meters,
                    total_price=pricing.calc_total(fabric.price_per_m, meters, garment),
                    status="принят", due_date=date.today() + timedelta(days=14),
                    tailor_id=current_user.id if current_user.role == "tailor" else None)
                db.session.add(order)
                db.session.flush()
                audit_service.log("update", "fabric", fabric.id, ["stock_m"])
                audit_service.log("create", "order", order.id,
                                  ["garment", "fabric_id", "meters", "total_price"])
                db.session.commit()
                return redirect(url_for("orders.view_order", order_id=order.id))
        if error:
            db.session.rollback()
    return render_template("order_form.html", fabrics=fabrics, clients=clients,
                           garments=list(pricing.WORK_COST), error=error)


@bp.route("/orders/<int:order_id>/assign", methods=["POST"])
@role_required("tailor")
def assign_order(order_id):
    order = get_order_for(current_user, order_id)
    error = order_service.assign(order, current_user)
    if error:
        flash(error)
    db.session.commit()
    return redirect(url_for("orders.view_order", order_id=order.id))


@bp.route("/orders/<int:order_id>/status", methods=["POST"])
@role_required("client", "tailor", "admin")
def change_status(order_id):
    order = get_order_for(current_user, order_id)
    error = order_service.change_status(
        order, request.form.get("status", ""), current_user, request.form.get("reason"))
    if error:
        db.session.rollback()
        flash(error)
    else:
        db.session.commit()
    return redirect(url_for("orders.view_order", order_id=order.id))


@bp.route("/orders/<int:order_id>/payments", methods=["POST"])
@role_required("tailor")
def add_payment(order_id):
    order = get_order_for(current_user, order_id)
    method = request.form.get("method", "")
    try:
        amount = Decimal(request.form.get("amount", "").replace(",", ".")).quantize(Decimal("0.01"))
        if not amount.is_finite():
            raise InvalidOperation
    except InvalidOperation:
        amount = Decimal("0")
    error = None if method in ("cash", "card") else "Неизвестный способ оплаты."
    error = error or order_service.add_payment(order, amount, method, current_user)
    if error:
        db.session.rollback()
        flash(error)
    else:
        db.session.commit()
    return redirect(url_for("orders.view_order", order_id=order.id))
