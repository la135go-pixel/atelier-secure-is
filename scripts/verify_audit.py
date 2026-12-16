"""Проверка целостности журнала аудита (цепочка HMAC).

Запуск: python scripts/verify_audit.py
Код возврата 0 - цепочка цела, 1 - обнаружен разрыв.
Значение последнего звена стоит периодически сохранять вне сервера: так обнаруживается и
удаление «хвоста» журнала.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from services import audit_service


def main() -> int:
    app = create_app()
    with app.app_context():
        ok, count, bad_id, last = audit_service.verify_chain()
    if ok:
        print(f"OK: проверено записей: {count}, цепочка цела.")
        print(f"Последнее звено (сохраните отдельно): {last}")
        return 0
    print(f"РАЗРЫВ на записи id={bad_id} (до неё проверено записей: {count}).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
