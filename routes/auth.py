"""Регистрация, вход, выход."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from extensions import db
from models import Client, User
from services import audit_service, auth_service, crypto_service

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        user, error = auth_service.authenticate(
            request.form.get("email", ""), request.form.get("password", ""))
        if user:
            auth_service.start_session(user)
            return redirect(url_for("orders.list_orders"))
    return render_template("login.html", error=error)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit_service.log("logout", "user", int(current_user.get_id()))
    db.session.commit()
    auth_service.end_session()
    return redirect(url_for("catalog.index"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "")
        password = request.form.get("password", "")
        error = auth_service.password_policy_error(password)
        if not error and (not email or "@" not in email or len(email) > 254
                          or not full_name or len(full_name) > 120
                          or len(crypto_service.normalize_phone(phone)) != 10):
            error = "Проверьте email, имя и телефон (10 цифр без кода страны)."
        if not error:
            try:
                user = User(email=email, password_hash=auth_service.hash_password(password),
                            role="client")
                db.session.add(user)
                db.session.flush()
                db.session.add(Client(
                    user_id=user.id, full_name=full_name,
                    phone_enc=crypto_service.encrypt_text(crypto_service.normalize_phone(phone)),
                    phone_hmac=crypto_service.phone_hmac(phone)))
                audit_service.log("register", "user", user.id, ["email", "full_name", "phone_enc"],
                                  user_id=user.id, role="client")
                db.session.commit()
                flash("Регистрация выполнена. Войдите в систему.")
                return redirect(url_for("auth.login"))
            except IntegrityError:
                db.session.rollback()
                error = "Не удалось зарегистрироваться с этими данными."
    return render_template("register.html", error=error)
