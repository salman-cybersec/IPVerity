CREATE TABLE IF NOT EXISTS devices (
  token_hash TEXT PRIMARY KEY,
  device_label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_devices_revoked ON devices(revoked);

CREATE TABLE IF NOT EXISTS support_email_deliveries (
  ticket_id TEXT PRIMARY KEY,
  device_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sending', 'sent')),
  created_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_support_delivery_device ON support_email_deliveries(device_hash);

CREATE TABLE IF NOT EXISTS rate_limits (
  id TEXT PRIMARY KEY,
  hits INTEGER NOT NULL
);


CREATE TABLE IF NOT EXISTS enrollment_daily_limits (
  day TEXT PRIMARY KEY,
  count INTEGER NOT NULL
);
