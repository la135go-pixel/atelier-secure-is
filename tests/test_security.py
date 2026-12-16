"""Автотесты безопасности проекта «Ателье» (pytest).

Покрывают: XSS/экранирование шаблонов, CSRF, IDOR, RBAC, списание остатка ткани,
валидацию пароля и Argon2id при регистрации, целостность HMAC-цепочки аудита.
Используется временная SQLite-БД, PostgreSQL для запуска не требуется:
    pytest -q tests/test_security.py
"""
import os
import re
import tempfile
import uuid
from datetime import date, timedelta
from decimal import Decimal
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest

# --- Окружение должно быть задано до импорта config/app/crypto_service ---
_TMP_DIR = tempfile.mkdtemp(prefix="atelier-security-tests-")
os.environ["SECRET_KEY"] = "pytest-secret-key-atelier"
os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(_TMP_DIR) / "test.db")
os.environ["COOKIE_SECURE"] = "0"

from cryptography.fernet import Fernet
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PG_UUID
from sqlalchemy.ext.compiler import compiles

os.environ["FERNET_KEYS"] = Fernet.generate_key().decode()
os.environ["HMAC_KEY_PHONE"] = "11" * 32
os.environ["HMAC_KEY_AUDIT"] = "22" * 32


# PostgreSQL-типы моделей компилируем для SQLite только в тестовой БД.
@compiles(JSONB, "sqlite")
def _compile_jsonb(type_, compiler, **kw):
    return "JSON"


@compiles(INET, "sqlite")
def _compile_inet(type_, compiler, **kw):
    return "VARCHAR(45)"


@compiles(PG_UUID, "sqlite")
def _compile_uuid(type_, compiler, **kw):
    return "CHAR(36)"


from argon2 import PasswordHasher
from flask import g, render_template

from app import create_app
from extensions import db
from models import AuditLog, Client, Fabric, Measurement, Order, Payment, User, UserSession
from services import audit_service, auth_service, crypto_service, pricing

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
PASSWORD = "Test-Password-2026!"
MEASUREMENTS = {"рост": 170, "грудь": 92.5, "талия": 80, "бёдра": 96, "рукав": 60, "плечи": 42}


@pytest.fixture()
def app():
    application = create_app()
    application.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with application.app_context():
        db.drop_all()
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


class FreshClient:
    """Обёртка test_client: сбрасывает кэш Flask-Login в g перед запросом.

    В тестах app context живёт всё время теста, а в production создаётся на
    каждый запрос. Без сброса current_user одного клиента «перетекал» бы в
    запросы другого test_client.
    """

    def __init__(self, app):
        self._client = app.test_client()

    def _reset(self):
        g.pop("_login_user", None)

    def get(self, *args, **kwargs):
        self._reset()
        return self._client.get(*args, **kwargs)

    def post(self, *args, **kwargs):
        self._reset()
        return self._client.post(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._client, name)


@pytest.fixture()
def web(app):
    return FreshClient(app)


# ----------------------------- вспомогательные функции -----------------------------

def make_user(email, role="client", password=PASSWORD, **kwargs):
    user = User(email=email.lower(), password_hash=auth_service.hash_password(password),
                role=role, **kwargs)
    db.session.add(user)
    db.session.flush()
    return user


def make_client_account(email="client@test.local", full_name="Клиент Тестов"):
    user = make_user(email, "client")
    client = Client(user_id=user.id, full_name=full_name,
                    phone_enc=crypto_service.encrypt_text("9001234567"),
                    phone_hmac=crypto_service.phone_hmac("9001234567"))
    db.session.add(client)
    db.session.flush()
    return user, client


def add_measurement(client, taken_by, data=None):
    m = Measurement(client_id=client.id, taken_by=taken_by.id,
                    data_enc=crypto_service.encrypt_json(data or dict(MEASUREMENTS)))
    db.session.add(m)
    db.session.flush()
    return m


def make_fabric(stock=Decimal("50.00"), price=Decimal("1000.00"), name="Ткань тестовая"):
    f = Fabric(article="F-" + uuid.uuid4().hex[:8].upper(), name=name, composition="лён",
               color="синий", price_per_m=price, stock_m=stock)
    db.session.add(f)
    db.session.flush()
    return f


def make_order(client_row, fabric, *, garment="брюки", meters=Decimal("2.50"), status="принят",
               tailor=None, measurement=None, total_price=None, comment=""):
    order = Order(
        client_id=client_row.id, tailor_id=tailor.id if tailor else None,
        fabric_id=fabric.id, measurement_id=measurement.id if measurement else None,
        garment=garment, comment=comment, meters=meters,
        total_price=(total_price if total_price is not None
                     else pricing.calc_total(fabric.price_per_m, meters, garment)),
        status=status, due_date=date.today() + timedelta(days=14))
    db.session.add(order)
    db.session.flush()
    return order


def logged_in(app, email, password=PASSWORD):
    http = FreshClient(app)
    resp = http.post("/login", data={"email": email, "password": password})
    assert resp.status_code == 302, f"login failed for {email}: {resp.status_code}"
    return http


def seed_two_clients_two_tailors():
    t1 = make_user("tailor1@test.local", "tailor")
    t2 = make_user("tailor2@test.local", "tailor")
    c1_user, c1 = make_client_account("client1@test.local", "Клиент Один")
    c2_user, c2 = make_client_account("client2@test.local", "Клиент Два")
    fabric = make_fabric(stock=Decimal("100.00"))
    m1 = add_measurement(c1, t1, {"рост": 170, "грудь": 92.5, "талия": 80,
                                  "бёдра": 96, "рукав": 60, "плечи": 42})
    m2 = add_measurement(c2, t2, {"рост": 165, "грудь": 86, "талия": 70,
                                  "бёдра": 92, "рукав": 58, "плечи": 38})
    order1 = make_order(c1, fabric, status="готов", tailor=t1, measurement=m1,
                        total_price=Decimal("5000.00"))
    order2 = make_order(c2, fabric, status="в работе", tailor=t2, measurement=m2,
                        total_price=Decimal("5000.00"))
    order_free = make_order(c1, fabric, status="принят", tailor=None, measurement=m1,
                            total_price=Decimal("5000.00"))
    db.session.commit()
    return {
        "t1": t1, "t2": t2, "c1_user": c1_user, "c2_user": c2_user,
        "c1": c1, "c2": c2, "fabric": fabric, "m1": m1, "m2": m2,
        "order1": order1, "order2": order2, "order_free": order_free,
    }


# ----------------------------- HTML-шаблоны и CSP -----------------------------

class FormCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self._form = {
                "method": (attrs.get("method") or "get").strip().lower(),
                "action": attrs.get("action", ""),
                "has_csrf": False,
            }
            self.forms.append(self._form)
        elif tag.lower() == "input" and self._form is not None:
            if (attrs.get("name") or "").strip() == "csrf_token":
                self._form["has_csrf"] = True

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self._form = None


def test_templates_have_no_inline_script_style_or_event_handlers():
    for path in sorted(TEMPLATES_DIR.glob("*.html")):
        html = path.read_text(encoding="utf-8")
        low = html.lower()
        assert "<script" not in low, f"инлайновый script в {path.name}"
        assert not re.search(r"\bstyle\s*=", low), f"атрибут style в {path.name}"
        assert not re.search(r"\son[a-z]+\s*=", low), f"обработчик события в {path.name}"
        assert "|safe" not in html and "| safe" not in html, f"|safe в {path.name}"


def test_all_post_forms_have_hidden_csrf_token():
    post_forms = 0
    for path in sorted(TEMPLATES_DIR.glob("*.html")):
        parser = FormCollector()
        parser.feed(path.read_text(encoding="utf-8"))
        for form in parser.forms:
            if form["method"] == "post":
                post_forms += 1
                assert form["has_csrf"], f"POST-форма без csrf_token в {path.name}: {form}"
    assert post_forms >= 10


def test_logout_form_is_post_with_csrf():
    parser = FormCollector()
    parser.feed((TEMPLATES_DIR / "base.html").read_text(encoding="utf-8"))
    logout_forms = [f for f in parser.forms if "auth.logout" in f["action"]]
    assert len(logout_forms) == 1
    assert logout_forms[0]["method"] == "post"
    assert logout_forms[0]["has_csrf"]


def test_logout_requires_post_and_revokes_session(app):
    user = make_user("logout@test.local", "client")
    db.session.commit()
    http = logged_in(app, user.email)
    assert http.get("/logout").status_code == 405
    assert http.get("/orders").status_code == 200

    resp = http.post("/logout")
    assert resp.status_code == 302
    assert http.get("/orders").status_code == 302  # после выхода доступа нет
    sessions = db.session.scalars(
        select(UserSession).where(UserSession.user_id == user.id)).all()
    assert sessions and all(s.revoked for s in sessions)


# ----------------------------- XSS и CSRF -----------------------------

def test_xss_payload_is_escaped_in_templates(app):
    payload = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
    fabric = SimpleNamespace(id=1, article="A-1", name=payload, composition="лён",
                             color="синий", price_per_m=Decimal("100.00"),
                             stock_m=Decimal("10.00"))
    pagination = SimpleNamespace(items=[fabric], has_prev=False, has_next=False,
                                 prev_num=0, next_num=0)
    with app.test_request_context("/?q=test"):
        catalog_html = render_template("catalog.html", pagination=pagination, q=payload)
        login_html = render_template("login.html", error=payload)
    for html in (catalog_html, login_html):
        assert "<script>" not in html
        assert "<img src=x" not in html
        assert "&lt;script&gt;" in html


def test_csrf_required_for_post_requests(app, web):
    app.config["WTF_CSRF_ENABLED"] = True
    assert web.post("/login", data={"email": "a@b.c", "password": "x" * 20}).status_code == 400
    assert web.post("/register", data={
        "email": "new@test.local", "full_name": "Тест Тестов", "phone": "9001234567",
        "password": "Long-Password-123"}).status_code == 400

    html = web.get("/login").get_data(as_text=True)
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match, "csrf_token не отрендерен"
    resp = web.post("/login", data={
        "csrf_token": match.group(1), "email": "nobody@test.local", "password": "x" * 20})
    assert resp.status_code == 200  # токен принят, запрос дошёл до проверки логина
    assert "Неверный логин или пароль" in resp.get_data(as_text=True)


# ----------------------------- Аутентификация -----------------------------

def test_register_validates_password_and_uses_argon2id(app, web):
    resp = web.post("/register", data={
        "email": "short@test.local", "full_name": "Иван Иванов",
        "phone": "9001234567", "password": "too-short-123"})
    assert resp.status_code == 200
    assert "не менее 15" in resp.get_data(as_text=True)
    assert db.session.scalar(select(User).where(User.email == "short@test.local")) is None

    long_password = "Correct-Horse-2026!"
    resp = web.post("/register", data={
        "email": "New@Example.Test", "full_name": "Иван Иванов",
        "phone": "+7 (900) 123-45-67", "password": long_password})
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    user = db.session.scalar(select(User).where(User.email == "new@example.test"))
    assert user is not None and user.role == "client"
    assert user.password_hash.startswith("$argon2id$")
    assert PasswordHasher().verify(user.password_hash, long_password)
    assert long_password not in user.password_hash

    client = db.session.scalar(select(Client).where(Client.user_id == user.id))
    assert client is not None
    assert "9001234567" not in client.phone_enc
    assert crypto_service.decrypt_text(client.phone_enc) == "9001234567"
    assert client.phone_hmac == crypto_service.phone_hmac("+7 (900) 123-45-67")

    audit_row = db.session.scalar(select(AuditLog).where(AuditLog.action == "register"))
    assert audit_row is not None and audit_row.role == "client"
    assert "9001234567" not in str(audit_row.changed_fields)
    assert long_password not in str(audit_row.changed_fields)


# ----------------------------- RBAC -----------------------------

def test_rbac_matrix_and_access_denied_audit(app):
    admin = make_user("admin@test.local", "admin")
    tailor = make_user("tailor@test.local", "tailor")
    client_user, client_row = make_client_account("client@test.local")
    db.session.commit()

    admin_http = logged_in(app, admin.email)
    assert admin_http.get("/admin/audit").status_code == 200
    assert admin_http.get("/admin/users").status_code == 200
    assert admin_http.get("/measurements/my").status_code == 403
    assert admin_http.get(f"/clients/{client_row.id}/measurements").status_code == 403

    tailor_http = logged_in(app, tailor.email)
    assert tailor_http.get("/admin/audit").status_code == 403
    assert tailor_http.get("/admin/users").status_code == 403
    assert tailor_http.get("/measurements/my").status_code == 403
    # у портного нет заказов этого клиента -> 404, а не 403 (не раскрываем IDOR)
    assert tailor_http.get(f"/clients/{client_row.id}/measurements").status_code == 404

    client_http = logged_in(app, client_user.email)
    assert client_http.get("/orders").status_code == 200
    assert client_http.get("/admin/audit").status_code == 403
    assert client_http.get("/admin/users").status_code == 403
    assert client_http.get(f"/clients/{client_row.id}/measurements").status_code == 403
    assert client_http.get("/measurements/my").status_code == 200

    anon = FreshClient(app)
    resp = anon.get("/orders")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]

    denied = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "access_denied", AuditLog.user_id == client_user.id)).all()
    assert denied and all(r.role == "client" for r in denied)
    assert any("/admin/audit" in (r.changed_fields or []) for r in denied)


# ----------------------------- IDOR и мерки -----------------------------

def test_idor_client_sees_only_own_orders_and_measurements(app):
    data = seed_two_clients_two_tailors()
    http = logged_in(app, data["c1_user"].email)

    assert http.get(f"/orders/{data['order1'].id}").status_code == 200
    assert http.get(f"/orders/{data['order2'].id}").status_code == 404

    listing = http.get("/orders").get_data(as_text=True)
    assert f'href="/orders/{data["order1"].id}"' in listing
    assert f'href="/orders/{data["order2"].id}"' not in listing

    resp = http.get("/measurements/my")
    assert resp.status_code == 200
    assert "170" in resp.get_data(as_text=True)
    viewed = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "view_measurements")).all()
    assert any(r.user_id == data["c1_user"].id and r.role == "client"
               and r.entity_id == data["c1"].id for r in viewed)

    assert http.get(f"/clients/{data['c2'].id}/measurements").status_code == 403


def test_idor_tailor_foreign_order_and_measurements(app):
    data = seed_two_clients_two_tailors()
    http = logged_in(app, data["t2"].email)

    assert http.get(f"/orders/{data['order1'].id}").status_code == 404
    assert http.post(f"/orders/{data['order1'].id}/assign").status_code == 404
    assert http.post(f"/orders/{data['order1'].id}/payments", data={
        "amount": "100.00", "method": "cash"}).status_code == 404
    assert http.get(f"/clients/{data['c1'].id}/measurements").status_code == 404

    # свой заказ виден, мерки его клиента доступны и просмотр логируется
    own_page = http.get(f"/clients/{data['c2'].id}/measurements")
    assert own_page.status_code == 200
    assert "165" in own_page.get_data(as_text=True)
    viewed = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "view_measurements", AuditLog.user_id == data["t2"].id)).all()
    assert viewed and viewed[-1].role == "tailor" and viewed[-1].entity_id == data["c2"].id

    # незакреплённый заказ виден всем портным, но оплату принимает только назначенный
    page = http.get(f"/orders/{data['order_free'].id}")
    assert page.status_code == 200
    assert "Принять оплату" not in page.get_data(as_text=True)
    resp = http.post(f"/orders/{data['order_free'].id}/payments", data={
        "amount": "100.00", "method": "cash"}, follow_redirects=True)
    assert resp.status_code == 200
    assert "только назначенный портной" in resp.get_data(as_text=True)
    assert db.session.scalar(select(func.count(Payment.id))) == 0


# ----------------------------- Заказы, ткань, платежи -----------------------------

def test_order_creation_deducts_stock_and_logs_audit(app):
    client_user, _client = make_client_account("buyer@test.local")
    fabric = make_fabric(stock=Decimal("5.00"), price=Decimal("1000.00"))
    db.session.commit()

    http = logged_in(app, client_user.email)
    resp = http.post("/orders/new", data={
        "garment": "брюки", "fabric_id": str(fabric.id), "meters": "2.50",
        "comment": "Тестовый заказ", "total_price": "1.00"})
    assert resp.status_code == 302

    order = db.session.scalar(select(Order).order_by(Order.id.desc()))
    assert order is not None and order.meters == Decimal("2.50")
    assert order.total_price == Decimal("7000.00")  # 2.5 * 1000 + 4500, цена не из формы
    db.session.refresh(fabric)
    assert fabric.stock_m == Decimal("2.50")

    create_logs = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "create", AuditLog.entity == "order")).all()
    assert len(create_logs) == 1 and create_logs[0].entity_id == order.id
    stock_logs = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "update", AuditLog.entity == "fabric")).all()
    assert stock_logs and "stock_m" in stock_logs[-1].changed_fields

    # ткани недостаточно: заказ не создаётся, остаток не меняется
    resp = http.post("/orders/new", data={
        "garment": "брюки", "fabric_id": str(fabric.id), "meters": "3.00"},
        follow_redirects=True)
    assert resp.status_code == 200
    assert "Недостаточно ткани" in resp.get_data(as_text=True)
    assert db.session.scalar(select(func.count(Order.id))) == 1
    db.session.refresh(fabric)
    assert fabric.stock_m == Decimal("2.50")


def test_payment_only_assigned_tailor_and_delivery_requires_full_payment(app):
    data = seed_two_clients_two_tailors()
    http = logged_in(app, data["t1"].email)
    order_id = data["order1"].id

    resp = http.post(f"/orders/{order_id}/status", data={"status": "выдан"},
                     follow_redirects=True)
    assert "оплачен не полностью" in resp.get_data(as_text=True)
    db.session.refresh(data["order1"])
    assert data["order1"].status == "готов"

    resp = http.post(f"/orders/{order_id}/payments", data={
        "amount": "1000.00", "method": "card"}, follow_redirects=True)
    assert resp.status_code == 200
    payments = db.session.scalars(select(Payment).where(
        Payment.order_id == order_id).order_by(Payment.id)).all()
    assert len(payments) == 1
    assert payments[0].amount == Decimal("1000.00") and payments[0].kind == "prepayment"

    resp = http.post(f"/orders/{order_id}/payments", data={
        "amount": "5000.00", "method": "cash"}, follow_redirects=True)
    assert "Некорректная сумма" in resp.get_data(as_text=True)
    assert len(db.session.scalars(select(Payment).where(Payment.order_id == order_id)).all()) == 1

    resp = http.post(f"/orders/{order_id}/payments", data={
        "amount": "4000.00", "method": "cash"}, follow_redirects=True)
    assert resp.status_code == 200
    payments = db.session.scalars(select(Payment).where(
        Payment.order_id == order_id).order_by(Payment.id)).all()
    assert len(payments) == 2 and payments[-1].kind == "final"

    resp = http.post(f"/orders/{order_id}/status", data={"status": "выдан"},
                     follow_redirects=True)
    assert resp.status_code == 200
    db.session.refresh(data["order1"])
    assert data["order1"].status == "выдан"
    payment_logs = db.session.scalars(select(AuditLog).where(
        AuditLog.action == "payment", AuditLog.entity_id == order_id)).all()
    assert len(payment_logs) == 2 and all(r.role == "tailor" for r in payment_logs)


# ----------------------------- Целостность цепочки аудита -----------------------------

def test_audit_chain_integrity_and_role_is_authenticated(app):
    user = make_user("auditor@test.local", "client")
    admin = make_user("admin2@test.local", "admin")
    db.session.commit()

    audit_service.log("login", "user", user.id, user_id=user.id, role="client")
    audit_service.log("create", "order", 42, ["total_price"], user_id=user.id, role="client")
    audit_service.log("status_change", "order", 42, ["status: принят -> отменён"],
                      user_id=admin.id, role="admin")
    db.session.commit()

    ok, count, bad_id, last = audit_service.verify_chain()
    assert ok is True and bad_id is None and count == 3
    rows = db.session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert len(rows) == 3
    assert rows[0].prev_hmac == "0" * 64
    assert last == rows[-1].row_hmac

    # Подмена роли в записи ломает HMAC: роль входит в цепочку.
    target = rows[1]
    target.role = "admin"
    db.session.commit()
    ok, count, bad_id, _ = audit_service.verify_chain()
    assert ok is False
    assert bad_id == target.id
    assert count == 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
