ALTER TABLE p7m_jobs ADD COLUMN IF NOT EXISTS signature_profile text NOT NULL DEFAULT 'CADES_BES'
    CHECK (signature_profile IN ('CADES_BES', 'CADES_T'));
