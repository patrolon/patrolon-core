-- External systems Core reads from. A NUT server needs no credentials.
CREATE TABLE integrations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    type          text NOT NULL CHECK (type IN ('nut')),
    name          text NOT NULL,
    host          text NOT NULL,
    port          integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ok', 'error')),
    error         text NOT NULL DEFAULT '',
    last_sync_at  timestamptz,
    failing_since timestamptz,
    next_run_at   timestamptz NOT NULL DEFAULT now(),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX integrations_address_idx ON integrations (lower(host), port);

ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check
    CHECK (kind IN ('container', 'disk', 'interface', 'check', 'custom', 'ups'));
