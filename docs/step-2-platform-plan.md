# Шаг 2: Windows API и крейты

Каждый модуль демона прячется за трейтом из `crates/core`: `ProcessSource`, `SocketSource`,
`AutorunSource`, `Firewall`. Так ядро остаётся без Windows-кода, а под Linux потом
пишутся альтернативные реализации (procfs, netlink, systemd/cron, nftables).

## Крейты

| Крейт | Зачем |
|---|---|
| `windows` (`windows-rs`, точечные features) | Безопасные обёртки над Win32/COM: WFP, Task Scheduler (COM), WinTrust, Toolhelp, IP Helper. |
| `windows-sys` (уже подключён) | Сырые FFI там, где обёртки не нужны (SDDL, токены). |
| `windows-service` (уже подключён) | SCM, плюс `install` / `uninstall` в `heimdalld`. |
| `yara-x` | Движок YARA на Rust от VirusTotal: компиляция в памяти, без libyara/C-тулчейна. |
| `zip` | Архивы YARA-репозиториев, полные дампы и офлайн-импорт. |
| `goblin` | Разбор PE: секции для энтропии, импорты, `imphash` (этап 3, частично уже на шаге 2 для `FileFacts`). |
| `sha2` | SHA-256 файлов, потоково, с кешем по `(путь, размер, mtime)`. |
| `tray-icon` + `muda` | Иконка и меню в трее (UI). |
| `gpui` (git, `zed-industries/zed`) + `gpui-component` по необходимости | Интерфейс. |
| `win-toast-notify` / WinRT через `windows` (`UI_Notifications`) | Toast-уведомления из процесса UI (служба в Session 0 их показать не может). |

## Windows API по модулям

### Процессы
* `CreateToolhelp32Snapshot` + `Process32FirstW/NextW`: список PID, PPID, имя, число потоков. Самый дешёвый полный обход.
* `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `QueryFullProcessImageNameW` (путь), `GetProcessTimes` (время старта и CPU), `GetProcessMemoryInfo` (RAM). Защищённые PPL-процессы дают `ACCESS_DENIED`; такие показываем без пути, а не падаем.
* Командная строка: `NtQueryInformationProcess(ProcessCommandLineInformation)` (класс 60, Win 8.1+). Чтение PEB через `ReadProcessMemory` не нужно.
* Владелец: `OpenProcessToken` → `GetTokenInformation(TokenUser)` → `LookupAccountSidW`.
* Подпись: `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_REVOKE_NONE`, без похода в сеть) плюс каталожные подписи через `CryptCATAdminAcquireContext2` / `CryptCATAdminCalcHashFromFileHandle2`: у системных файлов подпись лежит в каталоге, а не в самом файле. Результат кешируется по SHA-256.
* Видимое окно (эвристика майнеров): `EnumWindows` + `GetWindowThreadProcessId` + `IsWindowVisible`. Служба в Session 0 чужие рабочие столы не видит, поэтому этот факт присылает UI-процесс по IPC.
* Действия: `NtSuspendProcess` / `NtResumeProcess` для «Заморозить», `TerminateProcess` для «Убить». Обычный пользователь может так действовать только над своими процессами.
* Позже: ETW `Microsoft-Windows-Kernel-Process` для событий старта и завершения в реальном времени вместо опроса (крейт `ferrisetw`).

### Сеть
* `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` и `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` для `AF_INET` и `AF_INET6` (IP Helper): соединения с PID без драйвера. `first_seen` проставляет демон, сравнивая соседние опросы.
* Имена хостов для правила пулов: ETW `Microsoft-Windows-DNS-Client` (событие 3008) соотносит запросы с PID. Обратный DNS не используем.
* Stratum-полезная нагрузка без драйвера недоступна. Варианты на потом: WFP callout (нужен драйвер) или ETW `Microsoft-Windows-TCPIP` для метаданных. До тех пор правило `miner.stratum` молчит, работают остальные три слоя.

### Автозагрузка (Baseline)
* Реестр: `RegOpenKeyExW` / `RegEnumValueW` по `HKLM` и каждому `HKU\<SID>` (`Run`, `RunOnce`, `Policies\Explorer\Run`, `Winlogon\Shell` и `Userinit`, `Image File Execution Options\*\Debugger`). Мгновенная реакция на изменения: `RegNotifyChangeKeyValue`.
* Папки Startup: `SHGetKnownFolderPath(FOLDERID_CommonStartup)` и профили пользователей, слежение через `ReadDirectoryChangesW`.
* Планировщик заданий: COM `ITaskService` → `GetFolder("\\")` → рекурсивно `GetTasks(TASK_ENUM_HIDDEN)`, затем `IExecAction::Path` / `Arguments`.
* Службы: `EnumServicesStatusExW` + `QueryServiceConfigW`.

### Фаервол (WFP)
* `FwpmEngineOpen0` с динамической сессией (`FWPM_SESSION_FLAG_DYNAMIC`): если демон упадёт, его фильтры снимутся сами и сеть не останется заблокированной навсегда. Постоянные правила восстанавливаются из SQLite при старте.
* Свой провайдер и подслой (`FwpmProviderAdd0`, `FwpmSubLayerAdd0`) с фиксированными GUID, чтобы удалять только своё.
* Блок по IP: `FwpmFilterAdd0` на `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` (исходящие) и `ALE_AUTH_RECV_ACCEPT_V4/V6` (входящие), условие `FWPM_CONDITION_IP_REMOTE_ADDRESS` (маска для CIDR). Блок для конкретного приложения: `FwpmGetAppIdFromFileName0` → `FWPM_CONDITION_ALE_APP_ID`.
* Тысячи адресов из фидов ставим пачками в одной транзакции (`FwpmTransactionBegin0` / `Commit0`).

### Безопасность самого демона (обязательно на шаге 2)
* Клиент IPC: `GetNamedPipeClientProcessId` → `OpenProcessToken` → `CheckTokenMembership(BUILTIN\Administrators)` + `TokenElevation`, отсюда уровень `Privilege` вместо нынешнего `ReadOnly`.
* Пути из запросов открываем под `ImpersonateNamedPipeClient`, работаем с хэндлом и только потом `RevertToSelf`.
* Каталог данных создаётся с защищённым DACL, владелец проверяется (подробнее в `crates/daemon/src/paths.rs`).
* Секреты (VT-ключ, abuse.ch Auth-Key): `CryptProtectData` с дополнительной энтропией, хранятся в таблице `secrets`.
* Карантин: `SetFileSecurityW` (только SYSTEM и Administrators) + `MoveFileExW` в каталог карантина. Исходный SDDL сохраняем для восстановления.

## Что выяснилось при запуске шага 1 (19.12.2026)
* abuse.ch (MalwareBazaar, URLhaus, ThreatFox) с 21.10.2026 отвечает `410 Gone` на старые URL выгрузок: нужен бесплатный Auth-Key и новые URL. Эти источники выключены; включаются, когда появится хранилище секретов.
* CoinBlockerLists на GitLab Pages теперь закрыт авторизацией. Нужно выбрать другой список майнинг-пулов.
* Feodo Tracker и Emerging Threats работают без ключа (ET: 1786 записей).
