-- Heimdall: схема SQLite, версия 1.
-- Время — INTEGER, миллисекунды Unix (heimdall_core::Timestamp).
-- Хеши — BLOB (32 байта SHA-256 / 16 байт MD5).
-- Сложные структуры (отчёты, payload алертов) — BLOB в MessagePack.

-- ───────────── Фиды ─────────────

-- Состояние каждого источника: метки условного GET и расписание.
CREATE TABLE feed_state (
    source_id            TEXT PRIMARY KEY,
    etag                 TEXT,
    last_modified        TEXT,
    last_checked_at      INTEGER,
    last_success_at      INTEGER,
    next_check_at        INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error           TEXT,
    item_count           INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Известные вредоносные хеши. PK начинается с hash → поиск по индексу без rowid.
CREATE TABLE known_hashes (
    hash       BLOB    NOT NULL,
    algo       INTEGER NOT NULL,          -- 0 = SHA-256, 1 = MD5
    source_id  TEXT    NOT NULL,
    family     TEXT,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (hash, algo, source_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX known_hashes_source ON known_hashes (source_id, last_seen);

-- IP / CIDR / домены из блоклистов и списков пулов.
CREATE TABLE net_indicators (
    source_id  TEXT    NOT NULL,
    value      TEXT    NOT NULL,          -- нормализованная строка (1.2.3.4, 10.0.0.0/8, example.com)
    kind       INTEGER NOT NULL,          -- 0 = IP, 1 = CIDR, 2 = домен
    category   TEXT    NOT NULL,          -- c2 | malware-distribution | generic | mining-pool
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (source_id, value)
) STRICT, WITHOUT ROWID;
CREATE INDEX net_indicators_value ON net_indicators (value);

-- Применённые наборы YARA (скомпилированный набор хранится файлом рядом с БД).
CREATE TABLE yara_rulesets (
    source_id      TEXT PRIMARY KEY,
    content_sha256 BLOB    NOT NULL,
    compiled_path  TEXT    NOT NULL,
    rule_count     INTEGER NOT NULL,
    skipped_files  INTEGER NOT NULL DEFAULT 0,
    applied_at     INTEGER NOT NULL
) STRICT;

-- ───────────── Сканер ─────────────

-- Кеш хешей файлов: не пересчитывать SHA-256, пока не изменились размер и mtime.
CREATE TABLE file_hash_cache (
    path        TEXT PRIMARY KEY COLLATE NOCASE,
    size        INTEGER NOT NULL,
    mtime       INTEGER NOT NULL,
    sha256      BLOB    NOT NULL,
    hashed_at   INTEGER NOT NULL
) STRICT;

-- Результаты мульти-скана по SHA-256; db_generation — поколение баз,
-- при смене которого результат считается устаревшим.
CREATE TABLE scan_results (
    sha256        BLOB PRIMARY KEY,
    report        BLOB    NOT NULL,       -- MultiScanReport (MessagePack)
    detections    INTEGER NOT NULL,
    participated  INTEGER NOT NULL,
    db_generation INTEGER NOT NULL,
    scanned_at    INTEGER NOT NULL
) STRICT;

-- Доверенные пользователем файлы (кнопка «Разрешить»): привязка к хешу, не к пути.
CREATE TABLE allowlist (
    sha256     BLOB PRIMARY KEY,
    path_hint  TEXT,
    added_at   INTEGER NOT NULL,
    note       TEXT
) STRICT;

-- ───────────── Алерты и события ─────────────

CREATE TABLE alerts (
    id           BLOB PRIMARY KEY,        -- UUID (16 байт)
    severity     INTEGER NOT NULL,        -- 0 Info, 1 Warning, 2 Critical
    kind         TEXT    NOT NULL,
    title        TEXT    NOT NULL,
    dedup_key    TEXT    NOT NULL,
    pid          INTEGER,
    process_path TEXT,
    sha256       BLOB,
    risk_score   INTEGER,
    count        INTEGER NOT NULL DEFAULT 1,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    payload      BLOB    NOT NULL         -- полный SecurityAlert (MessagePack)
) STRICT;
CREATE INDEX alerts_last_seen ON alerts (last_seen DESC);
CREATE INDEX alerts_unack ON alerts (acknowledged, severity);

-- Журнал событий (процессы, соединения) для истории и экспорта; чистится по retention.
CREATE TABLE events (
    id      INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL,
    kind    TEXT    NOT NULL,
    pid     INTEGER,
    payload BLOB    NOT NULL
) STRICT;
CREATE INDEX events_ts ON events (ts);

-- ───────────── VirusTotal ─────────────

CREATE TABLE vt_cache (
    sha256        BLOB PRIMARY KEY,
    malicious     INTEGER NOT NULL,
    suspicious    INTEGER NOT NULL,
    undetected    INTEGER NOT NULL,
    harmless      INTEGER NOT NULL,
    analysis_date INTEGER,
    fetched_at    INTEGER NOT NULL,
    not_found     INTEGER NOT NULL DEFAULT 0,  -- VT вернул 404: тоже кешируем, но короче
    raw_json      TEXT
) STRICT;

-- Отложенная очередь «проверить при подключении».
CREATE TABLE vt_queue (
    sha256          BLOB PRIMARY KEY,
    requested_at    INTEGER NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER,
    last_error      TEXT
) STRICT;

-- ───────────── Фаервол (WFP) ─────────────

CREATE TABLE firewall_rules (
    id            INTEGER PRIMARY KEY,
    direction     TEXT    NOT NULL,       -- in | out | both
    action        TEXT    NOT NULL,       -- block | allow
    remote        TEXT,                   -- IP / CIDR
    app_path      TEXT,
    protocol      INTEGER,                -- IPPROTO_*
    remote_port   INTEGER,
    origin        TEXT    NOT NULL,       -- user | feed:<source_id> | alert:<uuid>
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    wfp_filter_id INTEGER                 -- FWPM filter id после установки
) STRICT;
CREATE INDEX firewall_rules_remote ON firewall_rules (remote);

-- ───────────── Карантин ─────────────

CREATE TABLE quarantine (
    id             BLOB PRIMARY KEY,      -- UUID; файл: <uuid>.quar
    original_path  TEXT    NOT NULL,
    sha256         BLOB    NOT NULL,
    size           INTEGER NOT NULL,
    quarantined_at INTEGER NOT NULL,
    reason         TEXT    NOT NULL,
    alert_id       BLOB,
    original_sddl  TEXT,                  -- исходный дескриптор безопасности для восстановления
    restored_at    INTEGER,
    deleted_at     INTEGER
) STRICT;
CREATE INDEX quarantine_sha256 ON quarantine (sha256);

-- ───────────── Baseline автозагрузки ─────────────

CREATE TABLE baseline_snapshots (
    id         INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL,
    is_active  INTEGER NOT NULL DEFAULT 0,  -- текущий эталон (ровно один)
    note       TEXT
) STRICT;
CREATE UNIQUE INDEX baseline_one_active ON baseline_snapshots (is_active) WHERE is_active = 1;

CREATE TABLE baseline_entries (
    snapshot_id INTEGER NOT NULL REFERENCES baseline_snapshots (id) ON DELETE CASCADE,
    location    TEXT    NOT NULL,         -- сериализованный AutorunLocation
    name        TEXT    NOT NULL COLLATE NOCASE,
    command     TEXT    NOT NULL,
    image_path  TEXT,
    sha256      BLOB,
    signer      TEXT,
    PRIMARY KEY (snapshot_id, location, name)
) STRICT;

-- ───────────── Секреты ─────────────

-- Значения зашифрованы DPAPI (CryptProtectData, контекст машины + энтропия демона).
-- Ключи: vt-api-key, feed-auth:<source_id>.
CREATE TABLE secrets (
    key        TEXT PRIMARY KEY,
    blob       BLOB    NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
