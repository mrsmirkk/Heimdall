-- Heimdall, схема v4: история проверок по запросу.

-- Итог завершённой или прерванной проверки (ScanJobStatus в MessagePack):
-- экран «Сканер» и обзор показывают последнюю и после перезапуска службы.
CREATE TABLE scan_history (
    id          TEXT PRIMARY KEY,
    finished_at INTEGER NOT NULL,
    job         BLOB NOT NULL
) STRICT;

CREATE INDEX scan_history_finished ON scan_history (finished_at);
