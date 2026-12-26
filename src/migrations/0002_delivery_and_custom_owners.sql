-- Orders the queue of one destination.
ALTER TABLE outbox ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;
CREATE INDEX outbox_destination_idx ON outbox (topic, (coalesce(payload->>'deviceId', '')), seq)
    WHERE delivered_at IS NULL AND failed_at IS NULL;

-- The API key that created a custom resource.
ALTER TABLE resources ADD COLUMN api_key_id uuid REFERENCES api_keys (id) ON DELETE SET NULL;
CREATE INDEX resources_api_key_idx ON resources (api_key_id) WHERE removed_at IS NULL;

-- Failed guesses are now limited per client address, not by burning codes.
ALTER TABLE pairing_codes DROP COLUMN attempts;
