"""Мерки клиентов: ввод (портной) и просмотр (клиент - свои, портной - своих заказов)."""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from cryptography.fernet import InvalidToken
from sqlalchemy import select

from extensions import db
from models import Measurement, Order
from services import audit_service, crypto_service
from services.access_service import get_client_for_measurements, role_required

bp = Blueprint("measurements", __name__)

# Допустимые диапазоны, см
FIELDS = {"рост": (100, 230), "грудь": (50, 200), "талия": (40, 200),
          "бёдра": (50, 220), "рукав": (30, 90), "плечи": (25, 70)}


def _show(client):
    latest = db.session.scalar(select(Measurement).where(
        Measurement.client_id == client.id).order_by(Measurement.taken_at.desc()).limit(1))
    data = None
    if latest is not None:
        try:
            data = crypto_service.decrypt_json(latest.data_enc)
            audit_service.log("view_measurements", "client", client.id)
        except InvalidToken:
            # токен изменён или зашифрован неизвестным ключом: данные не показываем
            audit_service.log("integrity_error", "measurement", latest.id)
            flash("Ошибка целостности данных: мерки не могут быть показаны.")
    db.session.commit()
    return render_template("measurements.html", client=client, data=data, taken_at=(
        latest.taken_at if latest else None), fields=FIELDS,
        can_edit=current_user.role == "tailor")


@bp.route("/measurements/my")
@role_required("client")
def my():
    client = current_user.client
    if client is None:
        abort(404)
    return _show(client)


@bp.route("/clients/<int:client_id>/measurements", methods=["GET", "POST"])
@role_required("tailor")
def client_measurements(client_id):
    client = get_client_for_measurements(current_user, client_id)
    if request.method == "POST":
        values = {}
        for name, (lo, hi) in FIELDS.items():
            try:
                v = float(request.form.get(name, "").replace(",", "."))
            except ValueError:
                v = None
            if v is None or not (lo <= v <= hi):
                flash(f"Поле «{name}»: значение от {lo} до {hi} см.")
                return redirect(url_for("measurements.client_measurements", client_id=client.id))
            values[name] = v
        m = Measurement(client_id=client.id, taken_by=current_user.id,
                        data_enc=crypto_service.encrypt_json(values))
        db.session.add(m)
        db.session.flush()
        # привязываем свежие мерки к открытым заказам этого портного
        orders = db.session.scalars(select(Order).where(
                Order.client_id == client.id, Order.tailor_id == current_user.id,
                Order.status.in_(["принят", "в работе", "примерка"])).with_for_update()).all()
        for o in orders:
            o.measurement_id = m.id
        audit_service.log("create", "measurement", m.id, ["data_enc"])
        db.session.commit()
        return redirect(url_for("measurements.client_measurements", client_id=client.id))
    return _show(client)
