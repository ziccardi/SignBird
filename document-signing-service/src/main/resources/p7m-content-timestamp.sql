ALTER TABLE p7m_jobs
    ADD COLUMN IF NOT EXISTS content_timestamp boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS prepared_signing_time timestamptz,
    ADD COLUMN IF NOT EXISTS content_timestamp_token bytea;
