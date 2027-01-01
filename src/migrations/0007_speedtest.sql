-- Resource of the Speedtest Tracker agent.
ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check
    CHECK (kind IN ('container', 'disk', 'interface', 'check', 'custom', 'ups',
        'pool', 'drive', 'alert', 'system', 'route', 'service', 'certificate', 'speedtest'));
