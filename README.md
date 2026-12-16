# Ателье: защищённая информационная система (курсовая ТиМП)

Flask + PostgreSQL. Шифрование мерок и телефонов (Fernet), Argon2id, роли, журнал аудита с цепочкой HMAC.

## Запуск
1. `python -m venv .venv`, активировать, `pip install -r requirements.txt`
2. Создать БД: `createdb -U postgres atelier`
3. `psql -U postgres -d atelier -f sql/schema.sql`
4. В `sql/roles.sql` заменить `CHANGE_ME` на пароль, затем `psql -U postgres -d atelier -f sql/roles.sql`
5. `cp .env.example .env`; `python scripts/make_keys.py` - вставить ключи в `.env`; в `DATABASE_URL` указать пароль app_user
6. `psql -U postgres -d atelier -f sql/views.sql`
7. `python scripts/gen_data.py` (5200 заказов, пароль тестовых учёток выводится в конце)
8. `flask --app app run --cert=adhoc` и открыть https://127.0.0.1:5000 (предупреждение о сертификате - нормально)

Проверки: `python scripts/verify_audit.py`, `python -m unittest discover -s tests`.
Не коммитьте `.env`. Потеря FERNET_KEYS = потеря мерок и телефонов.
