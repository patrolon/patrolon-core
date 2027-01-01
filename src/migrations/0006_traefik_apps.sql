-- Resources of the Traefik agent.
ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check
    CHECK (kind IN ('container', 'disk', 'interface', 'check', 'custom', 'ups',
        'pool', 'drive', 'alert', 'system', 'route', 'service', 'certificate'));

-- When a resource got its status. Unknown for rows that predate the column, so
-- the default is set only afterwards.
ALTER TABLE resources ADD COLUMN status_since timestamptz;
ALTER TABLE resources ALTER COLUMN status_since SET DEFAULT now();

CREATE FUNCTION resources_status_since() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status OR (OLD.removed_at IS NOT NULL AND NEW.removed_at IS NULL) THEN
        NEW.status_since := now();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER resources_status_since BEFORE UPDATE ON resources
    FOR EACH ROW EXECUTE FUNCTION resources_status_since();

-- The app catalog. Core never requests url.
CREATE TABLE apps (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    url         text NOT NULL,
    icon        text NOT NULL DEFAULT '',
    resource_id uuid REFERENCES resources (id) ON DELETE SET NULL,
    version     text NOT NULL DEFAULT '',
    position    integer NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX apps_resource_idx ON apps (resource_id);
