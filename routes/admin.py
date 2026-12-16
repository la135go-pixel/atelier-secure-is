"""Администрирование: журнал аудита и учётные записи."""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select, update

from extensions import db
from models import AuditLog, User, UserSession
from services import audit_service
from services.access_service import role_required

bp = Blueprint("admin", __name__)


@bp.route("/admin/audit")
@role_required("admin")
def audit():
    action = request.args.get("action", "").strip()[:32]
    page = request.args.get("page", 1, type=int)
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    pagination = db.paginate(stmt, page=page, per_page=50, error_out=False)
    ok, count, bad_id, _ = audit_service.verify_chain()
    actions = db.session.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    return render_template("audit.html", pagination=pagination, action=action, actions=actions,
                           chain_ok=ok, chain_count=count, bad_id=bad_id)


@bp.route("/admin/users")
@role_required("admin")
def users():
    rows = db.session.scalars(select(User).order_by(User.id)).all()
    return render_template("users.html", users=rows)


@bp.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("Нельзя деактивировать собственную учётную запись.")
        return redirect(url_for("admin.users"))
    user.is_active = not user.is_active
    if not user.is_active:  # деактивация сразу завершает все сессии пользователя
        db.session.execute(update(UserSession).where(UserSession.user_id == user.id).values(revoked=True))
    audit_service.log("user_update", "user", user.id, ["is_active"])
    db.session.commit()
    return redirect(url_for("admin.users"))
