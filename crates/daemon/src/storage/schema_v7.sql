-- Heimdall, схема v7: наблюдение за брандмауэром Windows.

-- Последнее известное состояние: настройки сетей и доступ программ (MessagePack).
CREATE TABLE firewall_watch (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    state BLOB    NOT NULL
) STRICT;
