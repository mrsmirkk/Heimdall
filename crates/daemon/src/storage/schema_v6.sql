-- Heimdall, схема v6: память сканера.

-- Файлы из архивов, на которых правила промолчали. key — отпечаток имени, SHA-256
-- содержимого и версии правил; epoch — версия правил и службы: записи других версий
-- удаляются.
CREATE TABLE scan_memory (
    key     BLOB PRIMARY KEY,
    epoch   BLOB    NOT NULL,
    used_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Проверенные файлы: key — отпечаток пути и версии правил, record — хеши, отметка журнала
-- изменений NTFS и срабатывания (MessagePack).
CREATE TABLE scan_memory_files (
    key     BLOB PRIMARY KEY,
    epoch   BLOB    NOT NULL,
    record  BLOB    NOT NULL,
    used_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Содержимое архивов: итог проверки (MessagePack), хеши всех файлов внутри (SHA-256 и
-- MD5 подряд) и версия базы хешей, с которой они сверены.
CREATE TABLE scan_memory_archives (
    key             BLOB PRIMARY KEY,
    epoch           BLOB    NOT NULL,
    outcome         BLOB    NOT NULL,
    members         BLOB    NOT NULL,
    hash_generation INTEGER NOT NULL,
    used_at         INTEGER NOT NULL
) STRICT;
