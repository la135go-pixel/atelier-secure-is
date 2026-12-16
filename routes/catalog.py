"""Каталог тканей: просмотр (все), изменение остатков и цен (портной, администратор)."""
from decimal import Decimal, InvalidOperation

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select

from extensions import db
from models import Fabric
from services import audit_service
from services.access_service import role_required

bp = Blueprint("catalog", __name__)


@bp.route("/")
def index():
    q = request.args.get("q", "").strip()[:60]
    stmt = select(Fabric).order_by(Fabric.name, Fabric.id)
    if q:
        # icontains с autoescape: значения % и _ ищутся как обычные символы; запрос параметризован
        stmt = stmt.where(Fabric.name.icontains(q, autoescape=True))
    page = request.args.get("page", 1, type=int)
    pagination = db.paginate(stmt, page=page, per_page=50, error_out=False)
    return render_template("catalog.html", pagination=pagination, q=q)


@bp.route("/catalog/<int:fabric_id>", methods=["POST"])
@role_required("tailor", "admin")
def update_fabric(fabric_id):
    fabric = db.session.get(Fabric, fabric_id)
    if fabric is None:
        abort(404)
    try:
        stock = Decimal(request.form.get("stock_m", "").replace(",", "."))
        if stock < 0 or stock > 99999:
            raise InvalidOperation
        fabric.stock_m = stock
        fields = ["stock_m"]
        if current_user.role == "admin" and request.form.get("price_per_m"):
            price = Decimal(request.form["price_per_m"].replace(",", "."))
            if price <= 0 or price > 99999999:
                raise InvalidOperation
            fabric.price_per_m = price
            fields.append("price_per_m")
    except InvalidOperation:
        db.session.rollback()
        flash("Некорректное значение.")
        return redirect(url_for("catalog.index"))
    audit_service.log("update", "fabric", fabric.id, fields)
    db.session.commit()
    return redirect(url_for("catalog.index"))
