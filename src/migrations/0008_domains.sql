-- Watched domain names.
CREATE TABLE domains (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE,
    -- For registries that publish no expiry date.
    manual_expiry date,
    -- What the checks read last.
    facts         jsonb NOT NULL DEFAULT '{}',
    checked_at    timestamptz,
    started_at    timestamptz,
    next_check_at timestamptz NOT NULL DEFAULT now(),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE domain_changes (
    id        bigserial PRIMARY KEY,
    domain_id uuid NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    at        timestamptz NOT NULL DEFAULT now(),
    field     text NOT NULL,
    before    jsonb NOT NULL DEFAULT '[]',
    after     jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX domain_changes_domain_idx ON domain_changes (domain_id, field, id DESC);
