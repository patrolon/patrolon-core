-- At most one row: the password of the administrator, as an argon2id hash.
CREATE TABLE admin_password (
    id         boolean PRIMARY KEY DEFAULT true CHECK (id),
    hash       text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
