-- Public release assets the publisher declares one reported image contains, as
-- a canonical JSON list. They belong to this exact report, never to every
-- report of the same digest. NULL means the publisher declared none, which is
-- all that is known about reports recorded before this column existed.
ALTER TABLE product_artifacts ADD COLUMN public_inputs TEXT;
