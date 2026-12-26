CREATE TABLE devices (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL,
    platform     text NOT NULL,
    public_key   bytea NOT NULL UNIQUE,
    role         text NOT NULL DEFAULT 'device',
    push_token   text,
    push_key_enc bytea,
    preferences  jsonb NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    revoked_at   timestamptz
);

CREATE TABLE pairing_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind       text NOT NULL CHECK (kind IN ('device', 'agent')),
    code_hash  bytea NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    push_key_enc bytea,
    attempts   integer NOT NULL DEFAULT 0,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE agents (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key   bytea NOT NULL UNIQUE,
    kind         text NOT NULL,
    version      text NOT NULL DEFAULT '',
    ip           text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);

CREATE TABLE hosts (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id     uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    name         text NOT NULL,
    os           text NOT NULL DEFAULT '',
    arch         text NOT NULL DEFAULT '',
    labels       jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'unknown',
    last_seen_at timestamptz
);
CREATE UNIQUE INDEX hosts_agent_idx ON hosts (agent_id);

CREATE TABLE resources (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id     uuid REFERENCES hosts (id) ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('container', 'disk', 'interface', 'check', 'custom')),
    external_id text NOT NULL,
    name        text NOT NULL,
    status      text NOT NULL DEFAULT 'unknown',
    attributes  jsonb NOT NULL DEFAULT '{}',
    view        jsonb,
    removed_at  timestamptz,
    UNIQUE NULLS NOT DISTINCT (host_id, kind, external_id)
);

-- id is assigned by the source and deduplicates redelivery.
CREATE TABLE events (
    id          text PRIMARY KEY,
    host_id     uuid REFERENCES hosts (id) ON DELETE CASCADE,
    resource_id uuid REFERENCES resources (id) ON DELETE CASCADE,
    type        text NOT NULL,
    severity    text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    payload     jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX events_occurred_idx ON events (occurred_at DESC);

CREATE TABLE incidents (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    fingerprint     text NOT NULL,
    host_id         uuid REFERENCES hosts (id) ON DELETE CASCADE,
    resource_id     uuid REFERENCES resources (id) ON DELETE CASCADE,
    title           text NOT NULL,
    severity        text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    state           text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'resolved')),
    opened_at       timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    resolved_at     timestamptz
);
CREATE UNIQUE INDEX incidents_active_fingerprint_idx ON incidents (fingerprint) WHERE state <> 'resolved';

CREATE TABLE incident_events (
    incident_id uuid NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    event_id    text NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, event_id)
);

-- Daily partitions are created by the metrics writer.
CREATE TABLE metric_samples (
    entity_id uuid NOT NULL,
    at        timestamptz NOT NULL,
    "values"  jsonb NOT NULL,
    PRIMARY KEY (entity_id, at)
) PARTITION BY RANGE (at);

CREATE TABLE metric_rollups (
    entity_id  uuid NOT NULL,
    resolution integer NOT NULL CHECK (resolution IN (60, 900)),
    at         timestamptz NOT NULL,
    min_values jsonb NOT NULL,
    avg_values jsonb NOT NULL,
    max_values jsonb NOT NULL,
    PRIMARY KEY (entity_id, resolution, at)
);

CREATE TABLE checks (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('http', 'tcp')),
    definition jsonb NOT NULL,
    next_run_at timestamptz NOT NULL DEFAULT now(),
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL,
    key_hash     bytea NOT NULL UNIQUE,
    scope        text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);

CREATE TABLE notification_channels (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text NOT NULL UNIQUE,
    settings_enc bytea NOT NULL,
    enabled      boolean NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE outbox (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    topic           text NOT NULL,
    payload         jsonb NOT NULL,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz,
    failed_at       timestamptz,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_pending_idx ON outbox (next_attempt_at) WHERE delivered_at IS NULL AND failed_at IS NULL;

CREATE TABLE notification_log (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    notification_id uuid NOT NULL,
    device_id       uuid REFERENCES devices (id) ON DELETE CASCADE,
    channel         text NOT NULL,
    result          text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text NOT NULL DEFAULT '',
    details    jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Persisted state of the incident rule engine, one row per fingerprint.
CREATE TABLE incident_states (
    fingerprint text PRIMARY KEY,
    state       jsonb NOT NULL,
    pending     boolean NOT NULL DEFAULT false,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incident_states_pending_idx ON incident_states (fingerprint) WHERE pending;
