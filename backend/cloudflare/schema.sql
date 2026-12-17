CREATE TABLE IF NOT EXISTS devices (
  token_hash TEXT PRIMARY KEY,
  device_label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
  license_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_license_hash ON devices(license_hash);

CREATE TABLE IF NOT EXISTS licenses (
  key_hash TEXT PRIMARY KEY,
  plan TEXT NOT NULL CHECK (plan IN ('1_month', '6_months', '1_year', 'lifetime', 'trial')),
  duration_days INTEGER,
  expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'expired')),
  bound_fingerprint TEXT,
  created_at TEXT NOT NULL,
  activated_at TEXT,
  customer_name TEXT NOT NULL DEFAULT '',
  key_hint TEXT,
  encrypted_key TEXT,
  encrypted_iv TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_revoked ON devices(revoked);

CREATE TABLE IF NOT EXISTS license_activity (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_hash TEXT,
  key_hint TEXT,
  customer_name TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'owner',
  plan_before TEXT,
  plan_after TEXT,
  status TEXT,
  device_label TEXT,
  fingerprint_hint TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_license_activity_created ON license_activity(created_at DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_license_activity_license ON license_activity(license_hash, created_at DESC);

CREATE TABLE IF NOT EXISTS support_email_deliveries (
  ticket_id TEXT PRIMARY KEY,
  device_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sending', 'sent')),
  created_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_support_delivery_device ON support_email_deliveries(device_hash);

CREATE TABLE IF NOT EXISTS support_tickets (
  ticket_id TEXT PRIMARY KEY,
  device_hash TEXT NOT NULL,
  customer_name TEXT NOT NULL,
  customer_email TEXT NOT NULL,
  customer_phone TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  closed_at TEXT NOT NULL,
  close_reason TEXT NOT NULL,
  delivery_status TEXT NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending','sending','sent','failed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  ticket_status TEXT NOT NULL DEFAULT 'closed' CHECK (ticket_status IN ('open','closed'))
);
CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(ticket_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_support_tickets_created ON support_tickets(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_support_tickets_delivery ON support_tickets(delivery_status, created_at DESC);

CREATE TABLE IF NOT EXISTS rate_limits (
  id TEXT PRIMARY KEY,
  hits INTEGER NOT NULL
);


CREATE TABLE IF NOT EXISTS enrollment_daily_limits (
  day TEXT PRIMARY KEY,
  count INTEGER NOT NULL
);


-- Private Windows software release channel. Installer binaries live in a private R2 bucket.
CREATE TABLE IF NOT EXISTS app_releases (
  version TEXT PRIMARY KEY,
  object_key TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  published_at TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_app_releases_active ON app_releases(is_active, published_at DESC);


CREATE TABLE IF NOT EXISTS contact_messages (
  message_id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, customer_email TEXT NOT NULL,
  customer_phone TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL, message TEXT NOT NULL,
  delivery_status TEXT NOT NULL CHECK (delivery_status IN ('sending','sent','failed')),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_contact_messages_created ON contact_messages(created_at DESC);


-- Owner/Admin control-plane foundations. Management secrets are stored only as hashes.
CREATE TABLE IF NOT EXISTS management_keys (
  key_id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin')),
  permissions_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked_at TEXT,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_management_keys_status ON management_keys(status,created_at DESC);

CREATE TABLE IF NOT EXISTS management_audit_log (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_role TEXT NOT NULL CHECK (actor_role IN ('owner','admin','system')),
  actor_key_id TEXT,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL DEFAULT '',
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_management_audit_created ON management_audit_log(created_at DESC,event_id DESC);

CREATE TABLE IF NOT EXISTS release_candidates (
  candidate_id TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision > 0),
  notes TEXT NOT NULL DEFAULT '',
  asset_url TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  automated_status TEXT NOT NULL DEFAULT 'pending' CHECK (automated_status IN ('pending','passed','failed')),
  manual_status TEXT NOT NULL DEFAULT 'pending' CHECK (manual_status IN ('pending','passed','failed')),
  status TEXT NOT NULL DEFAULT 'staged' CHECK (status IN ('staged','testing','approved','published','rejected')),
  created_by TEXT NOT NULL DEFAULT 'owner',
  approved_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  published_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_release_candidates_status ON release_candidates(status,updated_at DESC);

CREATE TABLE IF NOT EXISTS troubleshooting_reports (
  report_id TEXT PRIMARY KEY,
  device_hash TEXT NOT NULL DEFAULT '',
  app_version TEXT NOT NULL DEFAULT '',
  app_revision INTEGER NOT NULL DEFAULT 0,
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','warning','error','critical')),
  title TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved','closed')),
  resolution TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_troubleshooting_reports_status ON troubleshooting_reports(status,created_at DESC);

CREATE TABLE IF NOT EXISTS plan_change_requests (
  request_id TEXT PRIMARY KEY,
  license_hash TEXT NOT NULL,
  device_hash TEXT NOT NULL DEFAULT '',
  current_plan TEXT NOT NULL,
  requested_plan TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','cancelled')),
  reviewed_by TEXT NOT NULL DEFAULT '',
  review_note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_plan_change_requests_status ON plan_change_requests(status,created_at DESC);
