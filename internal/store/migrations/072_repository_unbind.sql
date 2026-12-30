-- A failed remote revocation resumes forward; it must never reopen the binding.
ALTER TABLE repositories ADD COLUMN unbinding_at TEXT NOT NULL DEFAULT '';
