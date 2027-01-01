-- The health check of an app; NULL marks a check of the user. No cascade: the
-- resource and incident of the check are removed together with it.
ALTER TABLE checks ADD COLUMN app_id uuid UNIQUE REFERENCES apps (id);
