-- Схема БД «Ателье». Выполнять от имени владельца БД:
--   psql -U postgres -d atelier -f sql/schema.sql

CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    email           VARCHAR(254) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,                  -- Argon2id с солью
    role            VARCHAR(16)  NOT NULL CHECK (role IN ('client', 'tailor', 'admin')),
    is_active       BOOLEAN      NOT NULL DEFAULT true,
    failed_attempts SMALLINT     NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE clients (
    id          SERIAL PRIMARY KEY,
    user_id     INTEGER UNIQUE REFERENCES users(id),
    full_name   VARCHAR(120) NOT NULL,
    phone_enc   TEXT         NOT NULL,                      -- шифротекст Fernet
    phone_hmac  CHAR(64)     NOT NULL,                      -- слепой индекс (HMAC-SHA256)
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX ix_clients_phone_hmac ON clients (phone_hmac);

CREATE TABLE measurements (
    id         SERIAL PRIMARY KEY,
    client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
    taken_by   INTEGER NOT NULL REFERENCES users(id),
    taken_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    data_enc   TEXT NOT NULL                                -- JSON с мерками, шифротекст
);
CREATE INDEX ix_measurements_client ON measurements (client_id);

CREATE TABLE fabrics (
    id          SERIAL PRIMARY KEY,
    article     VARCHAR(32)  NOT NULL UNIQUE,
    name        VARCHAR(120) NOT NULL,
    composition VARCHAR(120),
    color       VARCHAR(40),
    price_per_m NUMERIC(10,2) NOT NULL CHECK (price_per_m > 0),
    stock_m     NUMERIC(8,2)  NOT NULL CHECK (stock_m >= 0)
);

CREATE TABLE orders (
    id             SERIAL PRIMARY KEY,
    client_id      INTEGER NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
    tailor_id      INTEGER REFERENCES users(id),
    fabric_id      INTEGER NOT NULL REFERENCES fabrics(id),
    measurement_id INTEGER REFERENCES measurements(id),
    garment        VARCHAR(60)  NOT NULL,
    comment        VARCHAR(500),
    meters         NUMERIC(5,2)  NOT NULL CHECK (meters > 0),
    total_price    NUMERIC(10,2) NOT NULL CHECK (total_price >= 0),
    status         VARCHAR(16) NOT NULL
                   CHECK (status IN ('принят', 'в работе', 'примерка', 'готов', 'выдан', 'отменён')),
    due_date       DATE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_orders_status     ON orders (status);
CREATE INDEX ix_orders_client_id  ON orders (client_id);
CREATE INDEX ix_orders_created_at ON orders (created_at);

CREATE TABLE payments (
    id          SERIAL PRIMARY KEY,
    order_id    INTEGER NOT NULL REFERENCES orders(id),
    amount      NUMERIC(10,2) NOT NULL CHECK (amount > 0),
    kind        VARCHAR(12) NOT NULL CHECK (kind IN ('prepayment', 'final')),
    method      VARCHAR(8)  NOT NULL CHECK (method IN ('cash', 'card')),
    accepted_by INTEGER NOT NULL REFERENCES users(id),
    paid_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_payments_order ON payments (order_id);

CREATE TABLE audit_log (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id        INTEGER,                                 -- без FK: история переживёт пользователя
    role           VARCHAR(16),
    action         VARCHAR(32) NOT NULL,
    entity         VARCHAR(32),
    entity_id      INTEGER,
    changed_fields JSONB,                                   -- имена полей, без значений мерок и паролей
    ip             INET,
    prev_hmac      CHAR(64) NOT NULL,
    row_hmac       CHAR(64) NOT NULL
);

CREATE TABLE sessions (
    id         UUID PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked    BOOLEAN NOT NULL DEFAULT false,
    ip         INET
);
CREATE INDEX ix_sessions_user ON sessions (user_id);
