-- hashcat-panel schema (SQLite)

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
  created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS jobs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id),
  label         TEXT,
  hash_mode     INTEGER NOT NULL,
  attack_mode   INTEGER NOT NULL,
  hash_file     TEXT NOT NULL,
  wordlist      TEXT,
  wordlist2     TEXT,
  mask          TEXT,
  rules         TEXT,
  pid           INTEGER,
  status        TEXT DEFAULT 'queued',     -- queued | running | stopped | finished | error
  session_name  TEXT,
  outfile       TEXT,
  potfile_path  TEXT,
  log_file      TEXT,
  started_at    TEXT,
  finished_at   TEXT,
  created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

-- A permanent record of cracked "hash:plain" lines, independent of the job
-- that produced them — so deleting a job doesn't erase what it found.
-- job_id is intentionally not a foreign key: the job row may later be
-- deleted while this archive entry remains. line_enc is the cracked line
-- encrypted with the same libsodium key as everything else in data/jobs/
-- (see includes/crypto.php) — this table is the one exception to "the
-- database never stores a hash value or a cracked password" mentioned in
-- the README, so it's held to the same at-rest standard as the rest.
CREATE TABLE IF NOT EXISTS cracked_archive (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id     INTEGER,
  job_label  TEXT,
  hash_mode  INTEGER NOT NULL,
  line_enc   TEXT NOT NULL,
  cracked_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_cracked_archive_mode ON cracked_archive(hash_mode);

CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER,
  action     TEXT NOT NULL,
  detail     TEXT,
  ip         TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, created_at);
