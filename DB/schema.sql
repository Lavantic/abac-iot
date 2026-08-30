CREATE TABLE subjects (
    user_id TEXT PRIMARY KEY,
    role TEXT,
    clearance_level INTEGER
);

CREATE TABLE resources (
    device_id TEXT PRIMARY KEY,
    device_type TEXT,
    security_label TEXT,
    location TEXT
);

CREATE TABLE policies (
    policy_id INTEGER PRIMARY KEY AUTOINCREMENT,
    conditions TEXT,
    effect TEXT
);

CREATE TABLE audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    subject_id TEXT,
    resource_id TEXT,
    operation TEXT,
    decision TEXT,
    reason TEXT
);