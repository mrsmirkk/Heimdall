-- Heimdall, схема v2: платформенный слой (шаг 2).

-- Baseline хранит запись целиком (MessagePack AutorunEntry): подпись и хеш
-- нужны для diff «было → стало». Данных в v1-таблице ещё не бывает.
DROP TABLE baseline_entries;
CREATE TABLE baseline_entries (
    snapshot_id INTEGER NOT NULL REFERENCES baseline_snapshots (id) ON DELETE CASCADE,
    location    TEXT    NOT NULL,         -- сериализованный AutorunLocation (Debug)
    name        TEXT    NOT NULL COLLATE NOCASE,
    payload     BLOB    NOT NULL,         -- AutorunEntry (MessagePack)
    PRIMARY KEY (snapshot_id, location, name)
) STRICT;

-- Классы точек автозапуска, недоступные при снятии эталона (например, задачи
-- без прав администратора): их не сравниваем, а при появлении доступа молча
-- добавляем в эталон.
ALTER TABLE baseline_snapshots ADD COLUMN unavailable TEXT NOT NULL DEFAULT '';

-- Изменения автозагрузки, о которых уже сообщили (чтобы не повторять алерт
-- после перезапуска демона). Очищается при принятии нового эталона.
CREATE TABLE baseline_reported (
    fingerprint TEXT PRIMARY KEY,
    detected_at INTEGER NOT NULL
) STRICT;

-- Одно правило на адрес и происхождение.
CREATE UNIQUE INDEX firewall_rules_unique ON firewall_rules (remote, origin);

-- Секреты шифруются DPAPI в контексте учётной записи службы (SYSTEM),
-- без CRYPTPROTECT_LOCAL_MACHINE, с энтропией демона.
