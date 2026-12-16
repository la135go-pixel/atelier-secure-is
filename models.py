"""Модели SQLAlchemy. Схема БД с ограничениями - в sql/schema.sql."""
import uuid
from datetime import datetime, timezone

from flask_login import UserMixin
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID

from extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False)          # client | tailor | admin
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_attempts = db.Column(db.SmallInteger, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class Client(db.Model):
    __tablename__ = "clients"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True)
    full_name = db.Column(db.String(120), nullable=False)
    phone_enc = db.Column(db.Text, nullable=False)           # шифротекст Fernet
    phone_hmac = db.Column(db.String(64), nullable=False)    # слепой индекс для поиска
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    user = db.relationship("User", backref=db.backref("client", uselist=False))


class Measurement(db.Model):
    __tablename__ = "measurements"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("clients.id"), nullable=False)
    taken_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    taken_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    data_enc = db.Column(db.Text, nullable=False)            # JSON с мерками, шифротекст


class Fabric(db.Model):
    __tablename__ = "fabrics"
    id = db.Column(db.Integer, primary_key=True)
    article = db.Column(db.String(32), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    composition = db.Column(db.String(120))
    color = db.Column(db.String(40))
    price_per_m = db.Column(db.Numeric(10, 2), nullable=False)
    stock_m = db.Column(db.Numeric(8, 2), nullable=False)


class Order(db.Model):
    __tablename__ = "orders"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("clients.id"), nullable=False, index=True)
    tailor_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    fabric_id = db.Column(db.Integer, db.ForeignKey("fabrics.id"), nullable=False)
    measurement_id = db.Column(db.Integer, db.ForeignKey("measurements.id"))
    garment = db.Column(db.String(60), nullable=False)
    comment = db.Column(db.String(500))
    meters = db.Column(db.Numeric(5, 2), nullable=False)
    total_price = db.Column(db.Numeric(10, 2), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="принят", index=True)
    due_date = db.Column(db.Date)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    client = db.relationship("Client")
    tailor = db.relationship("User", foreign_keys=[tailor_id])
    fabric = db.relationship("Fabric")
    payments = db.relationship("Payment", backref="order")


class Payment(db.Model):
    __tablename__ = "payments"
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("orders.id"), nullable=False)
    amount = db.Column(db.Numeric(10, 2), nullable=False)
    kind = db.Column(db.String(12), nullable=False)          # prepayment | final
    method = db.Column(db.String(8), nullable=False)         # cash | card
    accepted_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    paid_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class AuditLog(db.Model):
    __tablename__ = "audit_log"
    id = db.Column(db.BigInteger().with_variant(db.Integer(), "sqlite"), primary_key=True)
    ts = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    user_id = db.Column(db.Integer)                          # без FK: история переживает пользователя
    role = db.Column(db.String(16))
    action = db.Column(db.String(32), nullable=False)
    entity = db.Column(db.String(32))
    entity_id = db.Column(db.Integer)
    changed_fields = db.Column(JSONB)
    ip = db.Column(INET)
    prev_hmac = db.Column(db.String(64), nullable=False)
    row_hmac = db.Column(db.String(64), nullable=False)


class UserSession(db.Model):
    __tablename__ = "sessions"
    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked = db.Column(db.Boolean, nullable=False, default=False)
    ip = db.Column(INET)
