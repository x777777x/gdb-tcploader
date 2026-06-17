package store

const schemaSQL = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS capture (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source       TEXT NOT NULL DEFAULT '',
    file_path    TEXT NOT NULL,
    analyzed_at  TEXT NOT NULL,
    capture_from TEXT NOT NULL DEFAULT '',
    capture_to   TEXT NOT NULL DEFAULT '',
    total_packets INTEGER NOT NULL DEFAULT 0,
    total_flows   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS flow (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id  INTEGER NOT NULL REFERENCES capture(id),
    client_ip   TEXT NOT NULL,
    client_port INTEGER NOT NULL,
    server_ip   TEXT NOT NULL,
    server_port INTEGER NOT NULL,
    connection_id INTEGER NOT NULL DEFAULT 0,
    direction   TEXT NOT NULL DEFAULT 'outbound',
    packet_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE(capture_id, client_ip, client_port, server_ip, server_port, connection_id)
);

CREATE TABLE IF NOT EXISTS "transaction" (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id    INTEGER NOT NULL REFERENCES capture(id),
    flow_id       INTEGER NOT NULL REFERENCES flow(id),
    txn_id        INTEGER NOT NULL,
    connection_id INTEGER NOT NULL DEFAULT 0,
    start_time    TEXT NOT NULL,
    end_time      TEXT NOT NULL DEFAULT '',
    latency_ms    REAL NOT NULL,
    mode          TEXT NOT NULL DEFAULT 'autocommit',
    signature     TEXT NOT NULL DEFAULT '',
    primary_type  TEXT NOT NULL DEFAULT 'OTHER',
    stmt_count    INTEGER NOT NULL DEFAULT 0,
    client_ip     TEXT NOT NULL DEFAULT '',
    flow_order    INTEGER NOT NULL DEFAULT 0,
    match_status  TEXT NOT NULL DEFAULT 'unmatched'
);

CREATE INDEX IF NOT EXISTS idx_txn_capture ON "transaction"(capture_id);
CREATE INDEX IF NOT EXISTS idx_txn_flow    ON "transaction"(flow_id);
CREATE INDEX IF NOT EXISTS idx_txn_latency ON "transaction"(capture_id, latency_ms);
CREATE INDEX IF NOT EXISTS idx_txn_sig     ON "transaction"(capture_id, signature);
CREATE INDEX IF NOT EXISTS idx_txn_conn    ON "transaction"(connection_id);
CREATE INDEX IF NOT EXISTS idx_txn_match   ON "transaction"(capture_id, match_status);
CREATE INDEX IF NOT EXISTS idx_flow_conn   ON flow(connection_id);

CREATE TABLE IF NOT EXISTS statement (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id      INTEGER NOT NULL REFERENCES capture(id),
    txn_id          INTEGER NOT NULL REFERENCES "transaction"(id),
    stmt_index      INTEGER NOT NULL DEFAULT 0,
    sql             TEXT NOT NULL DEFAULT '',
    cmd_type        INTEGER NOT NULL DEFAULT 0,
    sql_type        TEXT NOT NULL DEFAULT 'OTHER',
    send_time       TEXT NOT NULL DEFAULT '',
    response_time   TEXT NOT NULL DEFAULT '',
    tables          TEXT NOT NULL DEFAULT '',
    req_latency_ms  REAL NOT NULL DEFAULT 0,
    idle_gap_ms     REAL NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_stmt_txn ON statement(txn_id);

CREATE TABLE IF NOT EXISTS txn_correlation (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    app_capture_id      INTEGER NOT NULL,
    db_capture_id       INTEGER NOT NULL,
    app_txn_id          INTEGER NOT NULL,
    db_txn_id           INTEGER NOT NULL,
    app_latency_ms      REAL NOT NULL,
    db_latency_ms       REAL NOT NULL,
    network_overhead_ms REAL NOT NULL DEFAULT 0,
    match_score         REAL NOT NULL DEFAULT 0,
    matched_at          TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_corr_pair ON txn_correlation(app_capture_id, db_capture_id);
CREATE INDEX IF NOT EXISTS idx_corr_app  ON txn_correlation(app_txn_id);
CREATE INDEX IF NOT EXISTS idx_corr_db  ON txn_correlation(db_txn_id);

CREATE TABLE IF NOT EXISTS precomputed (
    key   TEXT PRIMARY KEY,
    value TEXT
);
`
