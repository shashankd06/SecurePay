CREATE TABLE IF NOT EXISTS users (
    id uuid PRIMARY KEY,
    username text UNIQUE NOT NULL,
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('customer','reviewer'))
);

CREATE TABLE IF NOT EXISTS payments (
    id uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users,
    request_key text NOT NULL,
    merchant text NOT NULL,
    amount_cents integer NOT NULL CHECK (amount_cents BETWEEN 1 AND 10000000),
    status text NOT NULL CHECK (status IN ('approved','review','declined')),
    reasons text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(owner_id, request_key)
);
CREATE INDEX IF NOT EXISTS owner_time ON payments(owner_id, created_at DESC);
CREATE TABLE IF NOT EXISTS audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor uuid REFERENCES users,
    event text NOT NULL,
    payment_id uuid REFERENCES payments,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
