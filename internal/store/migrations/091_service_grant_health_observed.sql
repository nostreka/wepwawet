-- Each proxy side records when its own target last observed it, so readback
-- can tell a current observation from a state that stopped being reported.
-- The shared updated_at cannot: either side and every desired change move it.
ALTER TABLE service_workload_grants ADD COLUMN ingress_health_at TEXT;
ALTER TABLE service_workload_grants ADD COLUMN egress_health_at TEXT;

-- Heartbeats already move updated_at every thirty seconds for a reported
-- grant. Seeding from it keeps every live grant from reading as unobserved
-- between this migration and the first heartbeat that follows it.
UPDATE service_workload_grants SET ingress_health_at = updated_at WHERE ingress_health != '';
UPDATE service_workload_grants SET egress_health_at = updated_at WHERE egress_health != '';
