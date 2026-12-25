# Разработка

Нужны 64-разрядная Windows, Visual Studio Build Tools с C++ и Windows SDK, а также
Rust 1.100.1 (закреплён в `rust-toolchain.toml`; rustup поставит его сам):
gpui 0.3 использует `mem::DropGuard`, стабильный с 1.100.

```powershell
cargo test --workspace
```

Снимки всех экранов на выдуманных данных (без службы и без настроек пользователя):

```powershell
cargo run -p heimdall-ui --features shots -- --shots target\shots
```

Снимки для README (`docs/screenshots`), на английском:

```powershell
cargo run -p heimdall-ui --features shots -- --shots docs\screenshots readme en
```

Демон в консоли, без прав администратора, с отдельным каталогом данных:

```powershell
$env:HEIMDALL_DATA_DIR = "$PWD\devdata"; cargo run -p heimdall-daemon -- --console
```

Проверка IPC (во втором терминале, пока демон работает):

```powershell
cargo run -p heimdall-daemon --example ipc_ping
```

Фаервол WFP и задачи Планировщика требуют прав администратора: без них демон
работает, но правила только сохраняются в БД, а задачи не попадают в Baseline.
Проверка WFP из повышенной консоли:

```powershell
cargo test -p heimdall-daemon wfp -- --ignored
```

Ключ abuse.ch (MalwareBazaar, URLhaus, ThreatFox) задаётся запросом
`SetFeedAuthKey`; он шифруется DPAPI и подставляется в URL выгрузки, в логи не попадает.

Сканер, карантин и VirusTotal из консоли (`info`, `update-feeds`, `file <путь>`,
`folder <путь>`, `quick`, `full`, `quarantine <путь>`, `qlist`, `restore <id>`, `delete <id>`,
`vt <sha256>`, `status`):

```powershell
cargo run -p heimdall-daemon --example ipc_scan -- file C:\Windows\System32\notepad.exe
```

Служба требует Rust 1.95+ (yara-x 1.25). ClamAV необязателен: если на `127.0.0.1:3310`
слушает clamd, он подключается как ещё один модуль. Адрес меняется в `scanner.clamd_address`
и принимается только локальный (loopback) — содержимое файлов не уходит с машины.

Интерфейс (во втором терминале, пока демон работает):

```powershell
cargo run -p heimdall-ui
```

С запуском образцов в Песочнице Windows (компонент Windows Pro/Enterprise):

```powershell
cargo run -p heimdall-ui --features sandbox
```

Повторный запуск не открывает второй экземпляр, а показывает окно первого. Закрытие
окна сворачивает в трей (настраивается); выход — из меню значка в трее.

Темы:

```powershell
cargo run -p heimdall-ui -- --list-themes
```

## Установщик

```powershell
.\scripts\build-setup.ps1
```

Результат и его SHA-256 — в `target\dist`. Установщик собирается со статическим CRT в
отдельной папке `target\dist\build`. Пути исходников в программах заменяются на короткие,
чтобы в выпуск не попало имя пользователя; если путь этого компьютера остался, скрипт
останавливается с ошибкой.

Список сторонних лицензий скрипт собирает сам, а отдельно он собирается так:

```powershell
cargo run -p heimdall-core --example licenses -- THIRD-PARTY-LICENSES.txt
```
