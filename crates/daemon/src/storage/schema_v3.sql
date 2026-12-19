-- Heimdall, схема v3: карантин и VirusTotal (шаг 5).

-- Кто поместил файл в карантин (восстановить и удалить свою запись может
-- он сам, чужую — администратор) и ключ ChaCha20, которым зашифрован файл.
ALTER TABLE quarantine ADD COLUMN owner_sid TEXT;
ALTER TABLE quarantine ADD COLUMN owner_account TEXT;
ALTER TABLE quarantine ADD COLUMN cipher_key BLOB;

-- Путь, ради которого хеш поставлен в очередь (только для показа в тревоге),
-- и признак «файл отправлен на анализ»: такой хеш ждём, пока VT не досчитает.
ALTER TABLE vt_queue ADD COLUMN path TEXT;
ALTER TABLE vt_queue ADD COLUMN submitted INTEGER NOT NULL DEFAULT 0;

-- Суточный счётчик запросов к VT (по дню UTC), чтобы лимит переживал перезапуск.
CREATE TABLE vt_usage (
    day      INTEGER PRIMARY KEY,
    requests INTEGER NOT NULL
) STRICT;
