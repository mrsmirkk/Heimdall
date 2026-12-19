# Heimdall

Бесплатный open-source антивирус и инструмент ИБ для Windows. Без рекламы, без скрытой
телеметрии, работает офлайн. Демон запускается от `SYSTEM`, интерфейс — от обычного пользователя.

## Структура

```
crates/
  core/     общие типы, IPC-протокол, конфиги, скоринг, контракты (SandboxRunner, ThreatIntel)
  daemon/   heimdalld: Windows Service, SQLite, feed_updater, шина алертов, Named Pipe
  ui/       heimdall: система тем (GPUI-окно — шаг 2)
docs/       план шага 2, пример пользовательской темы
```

## Разработка

```powershell
cargo test --workspace
```

Демон в консоли, без прав администратора, с отдельным каталогом данных:

```powershell
$env:HEIMDALL_DATA_DIR = "$PWD\devdata"; cargo run -p heimdall-daemon -- --console
```

Проверка IPC (во втором терминале, пока демон работает):

```powershell
cargo run -p heimdall-daemon --example ipc_ping
```

Темы:

```powershell
cargo run -p heimdall-ui -- --list-themes
```

## Состояние

Шаг 1 готов: типы, IPC, скоринг (маскировка, подпись, энтропия, автозагрузка,
четыре слоя детекции майнеров), схема SQLite, обновление фидов (условный GET,
валидация, атомарное применение), 12 пар тем с проверкой контраста.

Что дальше — в [docs/step-2-platform-plan.md](docs/step-2-platform-plan.md).
