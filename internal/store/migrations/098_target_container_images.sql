-- The image references of every container on the host, stopped ones included,
-- as the target last read them. NULL means the host never reported them. The
-- time is separate from last_seen_at because a heartbeat may omit them.
ALTER TABLE targets ADD COLUMN container_images TEXT;
ALTER TABLE targets ADD COLUMN container_images_at TEXT;
