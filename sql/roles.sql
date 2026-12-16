-- Роль приложения и защита журнала. Выполнять от владельца БД ПОСЛЕ schema.sql:
--   psql -U postgres -d atelier -f sql/roles.sql
-- Замените CHANGE_ME на пароль из DATABASE_URL (в Git пароль не хранится).

CREATE ROLE app_user LOGIN PASSWORD 'AtelierAppPass2026';
GRANT CONNECT ON DATABASE atelier TO app_user;
GRANT USAGE ON SCHEMA public TO app_user;

GRANT SELECT, INSERT, UPDATE ON users, clients, measurements, fabrics,
      orders, payments, sessions TO app_user;
GRANT DELETE ON sessions TO app_user;
GRANT SELECT, INSERT ON audit_log TO app_user;              -- UPDATE и DELETE не выданы
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;

-- Журнал нельзя менять и удалять даже владельцу, пока триггер не отключён.
CREATE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log: изменение и удаление записей запрещено';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_log_immutable
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

CREATE TRIGGER trg_audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
