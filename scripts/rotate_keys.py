"""Ротация ключа шифрования: перешифровывает мерки и телефоны новым ключом.

Порядок:
 1. python scripts/make_keys.py - взять новый FERNET_KEYS (только первую часть);
 2. в .env: FERNET_KEYS="новый,старый"; сделать копию БД;
 3. python scripts/rotate_keys.py;
 4. убедиться, что приложение работает; удалить старый ключ из FERNET_KEYS.
Ключи HMAC (телефон, журнал) этим скриптом не меняются.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.fernet import InvalidToken
from sqlalchemy import select

from app import create_app
from extensions import db
from models import Client, Measurement
from services import audit_service, crypto_service


def main():
    app = create_app()
    done = bad = 0
    with app.app_context(), app.test_request_context():
        for model, field in ((Measurement, "data_enc"), (Client, "phone_enc")):
            for row in db.session.scalars(select(model)).yield_per(500):
                try:
                    setattr(row, field, crypto_service.rotate(getattr(row, field)))
                    done += 1
                except InvalidToken:
                    bad += 1
                    print(f"Не удалось расшифровать {model.__tablename__}.{field} id={row.id}")
        audit_service.log("key_rotation", "system", fields=[f"rotated: {done}", f"failed: {bad}"],
                          user_id=None, role="system")
        db.session.commit()
    print(f"Перешифровано записей: {done}, ошибок: {bad}.")
    if bad:
        print("Старый ключ удалять НЕЛЬЗЯ, пока есть ошибки.")


if __name__ == "__main__":
    main()
