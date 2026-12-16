-- Сценарии для скриншотов (запускать от ВЛАДЕЛЬЦА БД, не от app_user).

-- Сценарий 10. Подмена шифротекста: испортить символ в мерках одного клиента.
-- UPDATE measurements SET data_enc = overlay(data_enc placing 'X' from 30 for 1) WHERE id = 1;

-- Сценарий 11а. Попытка правки журнала: сработает триггер, будет исключение.
-- UPDATE audit_log SET action = 'login' WHERE id = 5;

-- Сценарий 11б. Правка с отключённым триггером: цепочка HMAC порвётся.
-- ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_immutable;
-- UPDATE audit_log SET action = 'login' WHERE id = 5;
-- ALTER TABLE audit_log ENABLE TRIGGER trg_audit_log_immutable;
-- Затем: python scripts/verify_audit.py  -> «РАЗРЫВ на записи id=5».

-- Скриншоты 1-3 (pgAdmin):
-- SELECT status, count(*) FROM orders GROUP BY status;
-- SELECT count(*) FROM orders;
-- SELECT id, client_id, left(data_enc, 40) AS data_enc FROM measurements LIMIT 5;
-- SELECT id, full_name, left(phone_enc, 40) AS phone_enc FROM clients LIMIT 5;
-- SELECT email, role, left(password_hash, 30) AS hash FROM users;
