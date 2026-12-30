-- A contract-2 prepared host is bound first through its independently
-- authenticated SSH recovery lane, then through its ordinary target mTLS
-- identity. This record is value-free evidence that the fixed bootstrap
-- completed for the exact lane and runtime pin.
CREATE TABLE platform_host_preparations (
    target_id              TEXT PRIMARY KEY REFERENCES targets(id),
    recovery_endpoint      TEXT NOT NULL,
    recovery_user          TEXT NOT NULL,
    recovery_host_key      TEXT NOT NULL,
    runtime_sha256         TEXT NOT NULL,
    prepared_at            TEXT NOT NULL,
    updated_at             TEXT NOT NULL
);

-- Enrollment retries are the same logical one-use grant when they present the
-- same token and CSR. The response contains public certificate material only;
-- the private key remains on the target and the stored token remains a verifier.
ALTER TABLE enrollment_tokens ADD COLUMN csr_sha256 TEXT;
ALTER TABLE enrollment_tokens ADD COLUMN response_json TEXT;
