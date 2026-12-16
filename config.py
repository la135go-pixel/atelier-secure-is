"""Конфигурация приложения. Все секреты читаются из .env (вне Git)."""
import os
from datetime import timedelta

from dotenv import load_dotenv

load_dotenv()

SESSION_HOURS = 2


class Config:
    SECRET_KEY = os.environ["SECRET_KEY"]                    # подпись cookie
    SQLALCHEMY_DATABASE_URI = os.environ["DATABASE_URL"]
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True                           # cookie недоступна скриптам
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
    SESSION_COOKIE_SAMESITE = "Lax"                          # не уходит с чужих форм
    PERMANENT_SESSION_LIFETIME = timedelta(hours=SESSION_HOURS)

    WTF_CSRF_ENABLED = True                                  # токены во всех POST-формах
