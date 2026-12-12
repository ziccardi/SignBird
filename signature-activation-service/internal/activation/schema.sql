CREATE TABLE IF NOT EXISTS activation_accounts (
    issuer text NOT NULL,
    subject text NOT NULL,
    encrypted_seed bytea NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    last_counter bigint NOT NULL DEFAULT -1,
    failure_window timestamptz NOT NULL DEFAULT now(),
    failures integer NOT NULL DEFAULT 0,
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE IF NOT EXISTS signature_requests (
    request_id text PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    credential_id text NOT NULL,
    key_id text NOT NULL,
    digest text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    signature text NOT NULL DEFAULT '',
    FOREIGN KEY (issuer, subject) REFERENCES activation_accounts (issuer, subject)
);

CREATE INDEX IF NOT EXISTS signature_requests_owner_created
    ON signature_requests (issuer, subject, created_at DESC);

ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS hash_algorithm text NOT NULL DEFAULT 'SHA-256'
    CHECK (hash_algorithm IN ('SHA-256', 'SHA-512'));
ALTER TABLE signature_requests ADD COLUMN IF NOT EXISTS signature_scheme text NOT NULL DEFAULT 'RSASSA-PKCS1-v1_5'
    CHECK (signature_scheme IN ('RSASSA-PKCS1-v1_5', 'ECDSA'));

CREATE TABLE IF NOT EXISTS document_grants (
    job_id text PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    credential_id text NOT NULL,
    key_id text NOT NULL,
    digest text NOT NULL,
    scheme text NOT NULL,
    expires_at timestamptz NOT NULL,
    signature text NOT NULL DEFAULT ''
);

-- Signature history also records explicitly authorized actors without TOTP enrollment.
ALTER TABLE signature_requests DROP CONSTRAINT IF EXISTS signature_requests_issuer_subject_fkey;

CREATE TABLE IF NOT EXISTS automatic_signing_grants (
    issuer text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL CHECK (client_id <> ''),
    credential_id text NOT NULL CHECK (credential_id ~ '^[a-f0-9]{32}$'),
    PRIMARY KEY (issuer, subject, client_id, credential_id)
);

CREATE TABLE IF NOT EXISTS automatic_signing_audit (
    request_id text PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL,
    credential_id text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    outcome text NOT NULL CHECK (outcome IN ('STARTED', 'SIGNED', 'FAILED', 'DENIED'))
);

CREATE TABLE IF NOT EXISTS dedicated_signing_credentials (
    credential_id text PRIMARY KEY CHECK (credential_id ~ '^[a-f0-9]{32}$'),
    key_id text NOT NULL CHECK (key_id ~ '^[a-f0-9]{32}$'),
    label text NOT NULL CHECK (btrim(label) <> ''),
    owner_issuer text NOT NULL,
    owner_subject text NOT NULL
);

CREATE TABLE IF NOT EXISTS managed_service_accounts (
    client_id text PRIMARY KEY,
    keycloak_id text NOT NULL UNIQUE,
    issuer text NOT NULL,
    subject text NOT NULL,
    credential_id text NOT NULL UNIQUE REFERENCES dedicated_signing_credentials (credential_id),
    created_by_issuer text NOT NULL,
    created_by_subject text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS otp_reset_audit (
    issuer text NOT NULL,
    subject text NOT NULL,
    admin_issuer text NOT NULL,
    admin_subject text NOT NULL,
    reset_at timestamptz NOT NULL DEFAULT now()
);

-- Existing grants require the credential owner's approval before further signatures.
ALTER TABLE automatic_signing_grants ADD COLUMN IF NOT EXISTS grant_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE automatic_signing_grants ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING', 'ACTIVE', 'SUSPENDED'));
CREATE UNIQUE INDEX IF NOT EXISTS automatic_signing_grant_id ON automatic_signing_grants (grant_id);

CREATE TABLE IF NOT EXISTS automatic_signing_authorization_audit (
    grant_id uuid NOT NULL,
    owner_issuer text NOT NULL,
    owner_subject text NOT NULL,
    client_id text NOT NULL,
    credential_id text NOT NULL,
    previous_status text NOT NULL,
    status text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE automatic_signing_grants ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS csc_digest_authorizations (
    sad_hash bytea PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL,
    credential_id text NOT NULL,
    key_id text NOT NULL,
    digest text NOT NULL,
    hash_algorithm text NOT NULL,
    signature_scheme text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS csc_digest_authorizations_expiry
    ON csc_digest_authorizations (expires_at);

ALTER TABLE csc_digest_authorizations ADD COLUMN IF NOT EXISTS grant_id uuid;
ALTER TABLE csc_digest_authorizations ADD COLUMN IF NOT EXISTS grant_revision bigint;
ALTER TABLE csc_digest_authorizations ADD COLUMN IF NOT EXISTS otp_subject text
    GENERATED ALWAYS AS (CASE WHEN grant_id IS NULL THEN subject END) STORED;
ALTER TABLE csc_digest_authorizations DROP CONSTRAINT IF EXISTS csc_digest_authorizations_issuer_subject_fkey;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='csc_digest_authorizations'::regclass
                   AND conname='csc_digest_authorizations_otp_account_fkey') THEN
        ALTER TABLE csc_digest_authorizations ADD CONSTRAINT csc_digest_authorizations_otp_account_fkey
            FOREIGN KEY (issuer, otp_subject) REFERENCES activation_accounts (issuer, subject) ON DELETE CASCADE;
    END IF;
END $$;
