"""Фабрика приложения. Запуск: flask --app app run --cert=adhoc"""
from flask import Flask, render_template, request
from flask_login import current_user

from config import Config
from extensions import csrf, db, login_manager


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    from services.auth_service import load_user_with_session
    login_manager.user_loader(load_user_with_session)

    from routes import admin, auth, catalog, measurements, orders
    for module in (auth, catalog, orders, measurements, admin):
        app.register_blueprint(module.bp)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        if current_user.is_authenticated:
            resp.headers["Cache-Control"] = "no-store"
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    for code in (400, 403, 404, 500):
        app.register_error_handler(
            code, lambda e, c=code: (render_template("error.html", code=c), c))

    return app


if __name__ == "__main__":
    create_app().run()
