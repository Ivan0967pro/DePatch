# Changelog

Все заметные изменения в **DePatch** фиксируются в этом файле.
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), нумерация версий следует [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] - 2026-12-12

### Added & Improved
- **Полная поддержка Antigravity 2.0 `v2.40.0+` (5-гейтовый движок x64, Windows / Linux / macOS + SSH Host):**
  - Добавлены новые гейты для обновлённой схемы авторизации `v2.40.0`: `ONBOARD_GATE_X64_JE` (+ вариант `no-nop` для Linux/macOS x64 — 4-байтный `nop` перед `call OnboardUser` и инвертированный `je` → `jmp`), `UNIFIED_LOGIN_GATE_X64` (`authclient.unifiedLoginEnabled` возвращает `false` по умолчанию при незаданной `AGY_UNIFIED_LOGIN`), `FREE_TIER_GATE_X64` (`authclient.checkFreeTierEligibility` возвращает `nil` сразу для всех 3 точек: `ValidateConsumerPlan`, `ValidateAndOnboardAccount`, `discoverPlanSourcesWithBusinessCtx.func3`) и `CONSUMER_ONBOARD_GATE_X64` (+ `no-nop` — обход `OnboardUser` в `ValidateConsumerPlan`).
  - Все новые x64-гейты продублированы во встроенном удалённом ELF64-патчере `SSH-хост` (`manager/remote_patcher.py`), а словарь `_ALL_AGY_CONCRETE_GATES` в `agy/patcher.py` теперь автоматически наследует `_ALL_MANAGER_CONCRETE_GATES`.
  - Повышена схема дискового кэша сканирования `_DISK_CACHE_SCHEMA` (`2` → `3`), чтобы старые 1-гейтовые записи `scan_cache.json` от `v1.5.0` автоматически пересканировались при обновлении до `v1.6.0`.
- **Интеграция расширения Google Flow (`flow.google.com`) в DePatch (`patcher/flow/`, GUI, CLI и Умные логи):**
  - Встроенное локальное расширение **DePatch — Google Flow** (`patcher/flow/extension`, без внешних запросов) упаковано во все сборки Windows, Linux и macOS (`build_windows.ps1`, `build_linux.sh`, `build_macos.sh`, `.github/workflows/build-python.yml`, `DePatch_Windows_x64.spec`).
  - Добавлена карточка **Google Flow** в GUI (установка/обновление в 1 клик, диалог подключения с авто-детектом Chrome/Edge/Brave, индикатор доступного обновления расширения, проверка доменов DNS/TCP:443 и живой мост логов из LevelDB WAL браузера в Умные логи и секцию `10c` диагностического отчёта), а также CLI-флаги `--flow-install` и `--flow-check`.
  - Кроссплатформенная поддержка Flow для Windows, Linux и macOS: определение реального домашнего каталога (`get_real_user_home()`) и прав файлов (`fix_posix_permissions()`) при работе под `sudo`, поддержка `open -a` для Chrome/Edge/Brave/Chromium на macOS, хранение курсора в `get_state_dir()` и очистка каталогов расширения в `core/uninstall.py`.

### Fixed
- В `core/diagnostics.py` отфильтрован сетевой шум `clearcut responded with http code:` в логах `language_server`.
- Устранён линт-дефект `F541` в `gui/app.py` и изолирована запись `update_apply.log` в юнит-тестах самообновления.

## [1.5.0] - 2026-12-08

### Added & Improved
- **Полная поддержка встроенного `SSH-хост` в Antigravity 2.0 (`V3`, `manager/remote_patcher.py`, `utils/asar.py`):**
  - Добавлен атомарный патчер для распакованных (`resources/app/dist/remote/`, включая Rudex) и упакованных (`resources/app.asar` с пересчётом SHA-256 integrity и синхронизацией `ElectronAsarIntegrity` в macOS `Info.plist`) сборок Antigravity 2.0 (`v2.38.0`).
  - На удалённом Linux-сервере (`~/.antigravity-hub-server`, `x64` и `arm64`) при подключении автоматически патчится `language_server` через встроенный потоковый ELF64 `mmap`-патчер (без 200 МБ копии в RAM, с `.agybak` и проверкой свободного места) и поднимается обратный SSH HTTP CONNECT VPN-туннель только для доменов Google AI API (`HTTPS_PROXY` + слияние `NO_PROXY`, без plain `HTTP_PROXY`, суженный `run.app` allowlist).
  - Устранён пинг-понг перезапусков при открытии нескольких SSH-окон (проверка живого порта `HTTPS_PROXY` в `/proc/$1/environ` и `(deleted)` exe), `agy_depatch_port_ok` переведён в fail-closed с фоллбэком `nc -z`, убрано повторное сканирование (`agy_dp_checked_sig`), защищён откат чистых файлов и добавлено обновление устаревших `.depatchbak`.
- **Умная диагностика, полное логирование и усиленная приватность (`core/diagnostics.py`, `__main__.py`, `cli.py`, `gui/app.py`):**
  - Добавлено отслеживание и отображение всех этапов и ошибок `SSH-хост` Antigravity 2.0 (релей `-R`, автопатч/перезапуск `language_server`, ретрансляция ключевых ошибок `remote-ls` через `awk`, код `AG2_SSH_REMOTE_UNPATCHED`).
  - В `sanitize_text()` устранена утечка IP с точкой/многоточием в конце (`Opened a window on 185.63.191.60.` → `<IP>.`), `http://IP:port`, `nameserver IP` (`\b` у `_IPV4_VERSION_CTX_RE`), IPv6 с ведущим `::` / `%zone` / хвостовым `:`, `<USER>@<IP>`, не-IP SSH-алиасы (`[ssh <SSH_HOST>]`, `ssh-remote+<REDACTED>`), русские папки Windows (`Рабочий стол`, `Загрузки`, …), UNC-серверы (`\\<HOST>\Users\<USER>`), многопарные `Cookie:` / `Set-Cookie:`, `wss://`, `?state=` и `x-api-key` / `x-auth-token` / `x-csrf-token`.
  - Отфильтрован шум `Invalid rule trigger: CORTEX_MEMORY_TRIGGER_UNSPECIFIED`, `[AutoUpdater]` в списке ошибок и ложные срабатывания `eof`, `3501` (только `#3501`), `valid license` (только `do not have a valid license`), `non-fatal` / `fatal=false`.
  - В `_classify_auth_status_line()` приоритет отдан `valid=false` перед `has_token=true`, `streamGenerateContent` с ошибкой больше не ставит чат `OK`, добавлен троттлинг `discover_antigravity_log_sources()` (5с), память смещений `known_offsets` между окнами IDE, слияние логов IDE на macOS, поддержка WSL / VS Code / Scoop / `~/.antigravity-hub-server/data/ls-*.log`, хвост `update_apply.log` (секция `10b`) и read-only fallback для `--watch-launch`.
  - Залогированы все CLI-флаги, интерактивные операции, детали патча/ошибок в GUI и ошибки самообновления.
- **Проверка на 19 официальных сборках и 147 автотестов:** подтверждён побайтовый патчинг и откат для Windows / macOS / Linux (`x64` и `arm64`) на Antigravity 2.0 `v2.38.0`, Antigravity IDE `v2.10.0` и `agy` CLI `v1.5.25`.

### Fixed
- **Снижение ложных срабатываний Windows Defender (принцип минимальных прав):**
  - В `core/guard.py` автозапуск `Update Guard` на Windows переведён с `schtasks /Create /XML` (`RunLevel=HighestAvailable`, вызывавшего `Behavior:Win32/Execution.A!ml`) на стандартный пользовательский `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` через `winreg` (с сохранением очистки старых задач при удалении).
  - Убран флаг `--uac-admin` из PyInstaller, добавлен `--noupx` во все сборочные скрипты и CI (плюс опция `-OneDir` в `build_windows.ps1`), убран `Unblock-File` в `utils/update.py`, заменены `taskkill`/`tasklist` на Win32 Toolhelp32 API (`ctypes.WinDLL(..., use_last_error=True)` с 64-битными `HANDLE`), а `_maybe_elevate()` запрашивает UAC только если целевой файл находится в системном каталоге (`Program Files` / `ProgramData` / `Windows`).
- **`ONBOARD_GATE_ARM64` в Node.js-патчере `agy` и надёжность патчеров (`vscode/patcher.py`, `ide/patcher.py`, `manager/patcher.py`, `agy/patcher.py`):**
  - В `_build_node_agy_patcher_js()` (`EXT_REV8`, кэш `schema: 2`) добавлен недостающий третий гейт `ONBOARD_GATE_ARM64` (теперь **3/3** гейта на ARM64 Linux/macOS), поддержка Mach-O Fat64 (`0xcafebabf`), исправлен фоллбэк `directConnect()` и проверка `can_patch_remote_bootstrap_js()` при апгрейде с прежних маркеров.
  - Исправлен порядок `resign_macos_binary` → `resign_macos_bundle`, создание бэкапа только при `all_unpatched`, ужесточён `IDE_RE`, добавлена очистка V8-кэшей в `do_restore()`, `_fast_find` в ELF-парсере `utils/binary.py` и `/opt/homebrew/bin` в `agy/discovery.py`.
- **Ядро, Guard, DNS и перезапуск (`core/engine.py`, `core/guard.py`, `core/network.py`, `core/uninstall.py`, `gui/app.py`):**
  - При обновлении `SSH-хост` на запущенном Antigravity 2.0 возвращается `restart_required=True` с явной подсказкой перезапустить приложение; статус SSH Host вычисляется вне кэша `language_server`, пути `app.asar` / `dist/remote/*.js` добавлены в `resolve_watch_paths()`.
  - `restore_network_dns()` больше не удаляет `dns_backup.json` при неудачном откате, а DNS-адреса валидируются через `ipaddress`; `uninstall.py` поддерживает версионированные имена `DePatch_v*` и отменяет удаление `~/.depatch` при сбое возврата DNS.
  - Добавлен backoff при исключениях в `run_guard_loop()`, потокобезопасный `append_guard_log()` с санитизацией, возврат `protected_targets` при неуспешном откате, допуск округления `-0.05с` в `is_hotswap_window()`, откат `Move-Item` и запись `update_apply.log` без BOM, `stdout/stderr=DEVNULL` для `xclip`/`wl-copy` (без 5с зависания).

## [1.2.0] - 2026-12-07

### Added & Improved
- **Второй гейт `ONBOARD_GATE_ARM64` для Apple Silicon / ARM64 (`manager/patcher.py`, `agy/patcher.py`):**
  - По реальному бинарю `language_server` (`Mach-O arm64`) добавлена уникальная сигнатура обхода `OnboardUser` (`authclient.ValidateAndOnboardAccount`, `CBNZ x1 -> NOP`) для Antigravity 2.0 и `agy --hub` на Apple Silicon.
- **Поддержка Mach-O `__lrodata_gopcln` и приоритет `.text` в ELF64 (`utils/binary.py`):**
  - Резолвер Go `pclntab` теперь распознаёт секцию `__lrodata_gopcln` в современных macOS-сборках, а парсер ELF64 берёт смещения и виртуальный адрес строго из `.text` поверх `.init`/`.plt`.
- **Реальная проверка TLS handshake и логи macOS (`core/engine.py`, `core/diagnostics.py`):**
  - `_probe_single_host()` теперь выполняет реальный TLS handshake с SNI поверх `TCP:443` и выделяет сбои `TLS_HANDSHAKE_FAILED` вместо ложного «Сеть и DNS в порядке».
  - `discover_antigravity_log_sources()` на macOS проверяет `~/Library/Logs/Antigravity/` (и ротированные логи `main*.log`, `language_server*.log`) с фоллбэком на `Application Support` и `.gemini/antigravity/logs`.
- **Единое хранилище `config.json` и вынос подсистемы DNS (`core/config.py`, `core/network.py`):**
  - Чтение и запись `config.json` между GUI и фоновым `Update Guard` объединены в `config.py` с реентерабельным межпроцессным локом `config.lock`, а ремонт/откат DNS и `hosts` вынесен из `engine.py` в `network.py`.

### Fixed
- **Надёжность macOS `codesign`, Windows mutex и самообновления (`utils/file.py`, `utils/admin.py`, `utils/update.py`, `utils/atomic.py`):**
  - После переподписи `resign_macos_binary()` / `resign_macos_bundle()` выполняется проверка `codesign --verify` с автооткатом при сбое.
  - `acquire_single_instance_lock()` обрабатывает `ERROR_ACCESS_DENIED (5)` на Windows при запущенной повышенной копии, а `focus_existing_window()` отсекает чужие окна Проводника и браузеров; `pgrep -f` экранирует имя процесса.
  - Убран fail-open проверки SHA-256 при редирект-фоллбэке в `perform_self_update()`, сравнение версий переведено на `packaging.version`, `atomic_copy_file_posix()` отсекает симлинки и на источнике бэкапа, а `ruff check source tests` подключён в CI.

## [1.1.0] - 2026-12-06

### Added & Improved
- **Диагностика прокси и сбоев DNS (`diagnostics.py`):**
  - Добавлен read-only анализатор `inspect_proxy_configuration()`: проверяет `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (с дедупликацией регистронезависимых дублей на Windows и одинаковых пар на POSIX, сохраняя различающиеся значения) и системный прокси Windows (`ProxyEnable`/`ProxyServer`/PAC в реестре), пингует только loopback-порты и выводит статус в отчёт без раскрытия внешних хостов и учётных данных.
  - Добавлен код проблемы **`PROXY_CONNECTION_FAILED`**: распознаёт `proxyconnect`, `connectex`, `err_proxy_connection_failed`, `err_tunnel_connection_failed` и `HTTP 407`, разделяя недоступный системный/env-прокси и устаревший порт в зависшем `language_server` без дублирования `LOG_NETWORK_ERROR`.
  - В `classify_live_log_line()`, `_parse_ag2_stages()` и `_parse_ide_stages()` (`auth.log`, `cloudcode.log`, `[hub stderr]`) точно выделяются сбои локального прокси (`127.x`/`localhost`/`[::1]`), DNS (`no such host`, `err_name_not_resolved`) и обновления OAuth-токена (`oauth2.googleapis.com/token`), а `I`-строки `loadCodeAssist` с сетевыми ошибками больше не засчитываются как успешный этап.
- **Версионированные имена файлов в GitHub Releases (`build-python.yml`, `utils/update.py`):** релизные бинарники и архивы теперь включают версию (`DePatch_v1.1.0_Windows_x64.exe`, `DePatch_v1.1.0_macOS`, `DePatch_v1.1.0_Linux_x64` и т.д.); бинарные алиасы без версии сохранены с теми же SHA-256 для совместимости автообновления с `v1.0.x` и 1-click установщиков, а `select_release_asset()` поддерживает оба формата (приоритет у версионированного).
- **Тесты:** добавлено 6 новых герметичных тестов диагностики, приватности, геометрии футера и очистки окружения PyInstaller с проверкой AST PowerShell 5.1 (всего **122** теста).

### Fixed
- **Надёжное самообновление Windows без скрытого PowerShell и сбоев PyInstaller 6.9+ / 6.22+:**
  - В `utils/update.py` добавлена нативная Python-замена работающего `.exe` через атомарное NTFS-переименование (`_windows_self_replace_inplace` → `.update_old.<pid>` с автоочисткой при старте и прямым перезапуском без запуска `powershell.exe`), а фолбэк и деинсталлятор (`uninstall.py`) переведены со скрытого `-WindowStyle Hidden -EncodedCommand` и C# `Add-Type` на читаемый временный `.ps1` (`-File`) с флагом `CREATE_NO_WINDOW`. Проверка ярлыков (`_windows_shortcut_needs_update`) также предварительно сверяет путь в `.lnk` на Python и не дёргает PowerShell впустую.
  - В `utils/admin.py` добавлен `clean_pyinstaller_env()`: очищает `_PYI_*`, `_MEIPASS`/`_MEIPASS2`, выставляет официальный `PYINSTALLER_RESET_ENVIRONMENT=1`, восстанавливает `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / `LIBPATH` из `*_ORIG` (или удаляет сегмент `sys._MEIPASS`) и убирает `TCL_LIBRARY` / `TK_LIBRARY` / `PYTHONHOME`, указывающие внутрь `_MEI<hex>`.
  - Подключено во всех точках перезапуска и фонового запуска: `_windows_self_replace_inplace()`, `_spawn_windows_self_replace()`, POSIX-перезапуск `perform_self_update()`, `_relaunch_source_process()`, `sync_desktop_shortcuts()`, все 4 резервных `subprocess.Popen` в `guard.install_autostart()`, `run_as_admin()` (`ShellExecuteW`), `quick_install_windows.ps1` и скрипт деинсталлятора в `uninstall.py`.
  - *Переход с уже установленного `v1.0.3`:* сам бинарник и ярлыки обновляются корректно; при автоперезапуске из старого `v1.0.3` кнопкой «Обновить» диалог PyInstaller может появиться один последний раз (достаточно нажать OK и открыть ярлык `DePatch`, либо обновиться через `quick_install_*.ps1/sh`). Начиная с `v1.1.0` автоперезапуск работает без ошибки.
- **Устранена обрезка кнопок в нижней панели GUI (`gui/app.py`):** футер переведён на 2 компактные строки — строка статуса занимает всю ширину окна (с автопереносом `wraplength`), а все правые ссылки (`Вернуть мой DNS`, `Проверить сеть`, `Очистить следы`, `Проверить обновления`, `Удалить DePatch`, `GitHub`) не обрезаются даже при минимальной ширине `700 px`.
- **Чистый живой монитор логов (`diagnostics.py`):** отфильтрованы падения sidecar-процессов сторонних плагинов (`Sidecar <plugin>/<name> exited with error`, например `android-cli-plugin`) и фоновый реконнект `[remote-control-...] WebChannel error callback triggered`; при подхвате старого лог-файла (`mtime < started - 5.0`) чтение стартует с `st_size`; лимит строки ошибки в журнале расширен со 160 до 220 символов.
- **Усиление приватности отчётов (`sanitize_text`):** маскировка учётных данных в URL (`http/https/socks4/4a/5/5h/ftp/ssh/sftp/scp`) с соблюдением границ `?`/`#` по RFC 3986 до запуска email-фильтра (`https://example.com?email=alice@corp.com` → `https://example.com?email=<EMAIL>`), а также исправленная редакция `Authorization: Bearer ...` и `Proxy-Authorization: Basic ...`.

## [1.0.3] - 2026-12-05

### Added
- **Полная поддержка Antigravity IDE v2.8+/v2.9+, SSH/WSL Remote и изолированный авто-перезапуск IDE:**
  - Комплексная обработка `out/main.js`, встроенного расширения `extensions/agy/vscode/extension.js`, предзагруженных обновлений Windows InnoSetup (`_/resources/app/...`), `~/.gemini/bin/agy[.exe]` (`--hub`) и очистка `CachedProfilesData` / `CachedData`.
  - **SSH/WSL Remote без VPN на VPS (обратный SSH-туннель):** при подключении к удалённому серверу (`~/.antigravity-ide-server`) IDE сама поднимает обратный SSH-туннель обратно на ваш ПК, автоматически патчит серверный бинарь `agy` и пускает через ваш VPN только запросы к Google AI API — на сам VPS никакой VPN ставить не нужно, остальной трафик сервера идёт как обычно.
  - Изолированный корректный **авто-перезапуск Antigravity IDE**: закрывает только `Antigravity IDE.exe` перед очисткой V8 `CachedData` (нулевое влияние на Antigravity 2.0 `Antigravity.exe`) и перезапускает клиент с цепочкой `explorer.exe` → прямой `Popen` при работе с правами администратора.
- **Все три гейта в объединённом бинаре `agy` и поддержка `extension.js` v1.12+:**
  - `agy/patcher.py` теперь снимает полный набор гейтов (`CLI_GATE` + `--hub` `hasValidAuth=true` + `onboardUser bypass`) с дисковым кэшем смещений (`scan_cache.json`) и горячей NTFS-заменой занятого `agy.exe`; отдельная карточка `Antigravity CLI (agy)` показывает только реально установленный CLI.
  - Поддержка Closure-минифицированного `extension.js` v1.12+ (`vscode/extension.js`) и удалённых серверов `~/.antigravity-ide-server` с защитой пропатченного `agy` от перезаписи при проверке SHA-512 и фоновом обновлении.
- **116 герметичных кроссплатформенных юнит- и бенчмарк-тестов**, матрица тестов macOS в CI и исправленные smoke-проверки Windows `--windowed`.

### Changed / Performance
- **Ускорение и усиление бинарного движка (`binary.py`, `atomic.py`, `file.py`):**
  - **15.4×** ускорение сканирования ARM64 wildcard-префиксов за счёт `_get_fixed_offset_anchor` и SIMD-поиска `_sre`.
  - Мультислайсовый патчинг 32/64-битных Mach-O `universal2`, фоллбэк `PT_LOAD` для stripped ELF64, исправления Go `1.16–1.24+` `pclntab` и `cgo`.
  - Потоковая запись и откат на POSIX буфером 4 МБ, корректный порядок `codesign` на macOS с автооткатом при ошибке и ограничения размера заголовков ASAR.

### Fixed
- **Укреплённые `Update Guard`, очистка и деинсталлятор:**
  - Защита от переиспользованных PID на Windows (`QueryFullProcessImageNameW` + `GetProcessTimes`), атомарный `config.json` с восстановлением из `.bak` и экспоненциальный backoff при повторных ошибках.
  - Безопасная генерация `plistlib` для macOS LaunchAgent и корректное экранирование `systemd`-юнитов на Linux.
  - В деинсталляторе остановка Update Guard гарантированно выполняется до отката файлов; исправлено декодирование вывода русских локалей Windows (`cp866`/`cp1251`).
- **Стабильность GUI, CLI, прав администратора и самообновления:**
  - Защита жизненного цикла Tkinter от `TclError` и повторного входа в модальные диалоги; безопасная работа с `None`-потоками в режиме `--noconsole`.
  - Исправления 64-битных Win32 `ctypes` (`ShellExecuteW` `HINSTANCE`, буфер обмена `CF_UNICODETEXT` с адресами `>4 ГБ`, `DwmSetWindowAttribute`) и сохранение домашнего каталога через `SUDO_USER`/`PKEXEC_UID`.
  - Самообновление строго по HTTPS с обязательной проверкой `SHA256SUMS.txt` и синхронизацией занятых копий `.exe` на Рабочем столе через NTFS rename-aside (`FILE_SHARE_DELETE`) и сравнение PE `FileVersion` (без даунгрейда Update Guard).
- **Умная диагностика и приватность отчётов (`diagnostics.py`):**
  - Устранена утечка IP/хостов в `ssh-remote+<hex>` и `wsl+<hex>`; приватные/LAN/VPS IP маскируются, при этом публичные IP Google API и DNS сохраняются для диагностики.
  - Строгий regex HTTP-статусов (устранены ложные ошибки из-за миллисекунд `.400`/`.500`), пропуск пустых каталогов свежих сессий IDE, штатный выход `exited with code: 0` больше не помечается как сбой, добавлено распознавание SSH Remote и фоновых обновлений IDE.
- **Кроссплатформенные скрипты и 1-click установщики:**
  - `quick_install_windows.ps1` переведён на чистый 7-битный ASCII с двойной совместимостью в Windows PowerShell 5.1 (`irm | iex` и локальный `Parser::ParseFile`), проверкой `SHA256SUMS.txt` и определением `ARM64` в WoW64.
  - В `quick_install_linux.sh` и `quick_install_macos.sh` добавлены проверка `SHA256SUMS.txt`, определение Apple Silicon под Rosetta 2 (`sysctl.proc_translated`), корректная обработка `SUDO_USER` и экранирование путей с пробелами; флаги PyInstaller синхронизированы с `DePatch_Windows_x64.spec` и CI.

## [1.0.2] - 2026-12-04

### Added
- **Быстрый движок бинарного анализа (`source/patcher/utils/binary.py`):** разбор заголовков PE, ELF64 и Mach-O (включая Universal/Fat) за `<0.2 мс`, сканирование только исполняемых секций (`.text` / `__TEXT,__text` — 65.5 МБ вместо 210 МБ), пропуск гейтов чужой архитектуры (`x64`/`arm64`), C-уровневый поиск по префиксному якорю и автоматический резолвер Go `pclntab` (`(*PersonalAuthValidator).Validate` / `ValidateAndOnboardAccount`) на случай коллизий сигнатур в новых сборках.
- **Проверенный дисковый кэш смещений (`~/.depatch/scan_cache.json`):** повторный запуск GUI, `--status` и Update Guard проверяет реальные 64 байта вокруг сохранённых смещений за ~5 мс без `mmap` 210-МБ бинаря (с мгновенной реакцией на любые изменения байтов).
- **Удаление следов прошлых патчеров и конфликтов (`source/patcher/core/cleanup.py`, кнопка «Очистить следы» в GUI, флаг `--cleanup`):** находит и безопасно чистит задачи Планировщика/автозапуск (`OpenAGPatcher*`, `EligibilityPatcher*`), старые процессы, каталоги, ярлыки и временные хвосты, не затрагивая рабочие бэкапы DePatch (`.agybak`/`.bak`/`.vscodebak`).
- **Детектор loopback-перехвата доменов Google API (`127.x` / `0.0.0.0` / `::1`):** диагностика больше не рапортует «Сеть в порядке», если прошлый прокси-патчер или `hosts` перенаправляет `cloudcode-pa` / `daily-cloudcode-pa` на `127.65.71.x`; баннер и `--fix-dns` / `--cleanup --clean-hosts` умеют безопасно комментировать эти записи с бэкапом и откатом.
- **Межпроцессная блокировка экземпляров (single-instance lock):** исключает дублирование окон GUI (при повторном клике выводит существующее окно на передний план на Windows) и дубликаты Update Guard.
- **Гарантированный ярлык или копия `.exe` на Рабочем столе в установщиках (`quick_install_windows.ps1`, `quick_install_linux.sh`, `quick_install_macos.sh`):** создаёт/обновляет ярлык `DePatch.lnk` на Рабочем столе и в меню «Пуск» при каждом запуске скрипта, а если ярлык создать не удалось — копирует сам `DePatch.exe` на Рабочий стол.

### Changed / Fixed
- **Ускорение старта GUI и самообновления на слабых ПК:** убран компилятор C# `Add-Type` из `sync_desktop_shortcuts` и `_spawn_windows_self_replace` (заменён прямым `ctypes.windll.shell32.SHChangeNotify`), стартовая инициализация сразу рисует карточки и уводит фоновую синхронизацию в поток.
- **Надёжное обновление через перегруженный VPN:** добавлен фоллбэк проверки релиза через `/releases/latest` redirect при HTTP 403 rate-limit `api.github.com`, ретраи и 256 КБ буфер скачивания.
- **Потоковая запись на POSIX и атомарные бэкапы:** `atomic_patch_file_posix()` снижает пик RAM на Linux/macOS с ~420 МБ до ~4 МБ; бэкапы пишутся через `.tmp` + `os.replace` с быстрой 3-точечной проверкой отличий; Update Guard получил адаптивную стабилизацию файлов и защиту от лимита `MAX_RESTARTS = 3` Electron.
- В статусе `Antigravity 2.0` и диагностическом отчёте теперь выводятся все применённые гейты (`hasValidAuth=true (x64) + onboardUser bypass (x64)`).

## [1.0.1] - 2026-12-04

### Fixed
- **Добавлен второй гейт обхода `OnboardUser` в Antigravity 2.0 (`ONBOARD_GATE_X64`):** исправлена ошибка первичного входа *«There was an unexpected issue setting up your account / Your current account is not eligible for Gemini Code Assist for individuals»* (`PERMISSION_DENIED · UNSUPPORTED_LOCATION`). Раньше при ошибке `OnboardUser` функция `PersonalAuthValidator.Validate` перепрыгивала проверку `hasValidAuth=true` и сбрасывала OAuth-токен; теперь ошибка `OnboardUser` пропускается (`jne -> nop; nop`), сохраняется токен и переход идёт сразу к `GetUserStatus`.
- **Сохранность чистого бэкапа `.agybak` при обновлении с 1 гейта на 2:** повторная обработка уже затронутого бинаря больше не перезаписывает исходную чистую резервную копию `.agybak`.
- В умной диагностике добавлено распознавание `UNSUPPORTED_LOCATION` и `not eligible for Gemini Code Assist`.

## [1.0.0] - 2026-12-03

Первый стабильный публичный релиз **DePatch v1.0.0** (объединяет всю функциональность ветки `2.x` с оптимизацией скорости, фоновой работой 24/7 и полным деинсталлятором).

### Added
- **Полное удаление DePatch с подтверждением (`source/patcher/core/uninstall.py`):** кнопка **«Удалить DePatch»** внизу окна GUI открывает нативный тёмный диалог подтверждения со списком удаляемых компонентов и опциями отката изменений Antigravity и DNS/hosts (также доступен CLI-флаг `--uninstall`). Останавливает и удаляет Update Guard, ярлыки, `~/.depatch` и все копии/запущенный бинарник на Windows, Linux и macOS.
- **Умные логи 24/7 в фоне при закрытом окне:** `Update Guard` (`--guard`) теперь параллельно запускает облегчённый фоновый сборщик умных логов (с защитой `monitor.lock` и без захвата буфера обмена), а открытый GUI автоматически подхватывает внешние обновления `guard.log`.
- **Синхронизация ярлыков macOS (`DePatch.command`):** `sync_desktop_shortcuts` теперь обновляет ярлыки-лаунчеры на Windows, Linux и macOS.

### Changed / Performance
- **Мгновенная синхронизация карточек GUI:** после фонового авто-восстановления `Update Guard`, горячей замены `language_server.exe` или подтверждения доступа (`get_auth_status valid=true`) статус карточки в GUI обновляется автоматически без нажатия «Обновить статус».
- **Stat-кэш сканирования компонентов (`discover_all`):** повторные проверки 205-МБ бинаря не перечитывают файл, если не изменились размер и `mtime_ns`, с мгновенной инвалидацией при обработке/откате.
- **Параллельная сетевая диагностика и чтение DNS из реестра Windows:** `check_network_diagnostics` опрашивает все хосты и DNS параллельно, а `_get_system_dns_servers` читает настройки из реестра за `<1 мс` вместо холодного старта PowerShell (~400 мс).
- **Параллельный сбор отчёта и кэш статического профиля устройства (`diagnostics.py`):** `collect_device_profile` кэширует неизменные характеристики железа, а `analyze_antigravity_launch` запускает независимые проверки параллельно.
- **Быстрая запись без лишнего двойного хеширования:** убрано избыточное двойное SHA-256 хеширование 205 МБ файла во время горячей замены, а CLI-режим на Windows переведён на точечную запись по смещению (`<2 мс`).

## [2.6.1] - 2026-12-03

### Fixed
- **Исправлен перезапуск окна после самообновления на Windows:** убран несовместимый флаг `DETACHED_PROCESS` при запуске PowerShell 5.1 (из-за которого скрипт замены завершался без выполнения, оставляя `.update_new`), добавлен запасной NTFS-перенос и быстрый выход через `_exit_for_restart()`.
- **Синхронизация ярлыков, иконок и старых копий при обновлении:** после самообновления и при старте обновляются ярлыки `DePatch.lnk` на рабочем столе и в меню «Пуск» (с `IconLocation` и `SHChangeNotify` для обновления иконки в Проводнике) и синхронизируются существующие копии в `Downloads` / `AppData\Local\DePatch`.

## [2.6.0] - 2026-12-03

### Added
- **Безопасное исправление DNS / `hosts` в 1 клик (с бэкапом и откатом):**
  - При запуске DePatch в фоне проверяет доступность `cloudcode-pa`, `daily-cloudcode-pa` и `generativelanguage`. При ошибке `no such host` (например, сломанный сторонний прокси-DNS или устаревшие строки в `hosts`, из-за которых Antigravity 2.0 выдаёт `Error Loading Models`) в окне автоматически появляется баннер с кнопкой **«Починить DNS»**.
  - Поэтапный щадящий ремонт: сначала комментируются только конфликтующие строки `googleapis.com` в `hosts` (с сохранением `~/.depatch/hosts.depatch.bak`), затем `ipconfig /flushdns`, и только при необходимости переключается DNS активного интернет-адаптера (маршрут `0.0.0.0/0`) на `1.1.1.1 / 8.8.8.8` с сохранением исходных настроек в `~/.depatch/dns_backup.json` и автоматическим откатом при неудаче.
  - После успешного исправления мягко перезапускается `language_server.exe`, чтобы список моделей в Antigravity подгрузился сразу.
  - В нижней панели появляется кнопка **«Вернуть мой DNS»** для отката в 1 клик (также добавлены CLI-флаги `--fix-dns` и `--restore-dns`).

## [2.5.2] - 2026-12-03

### Added
- **Глубокая диагностика DNS / `hosts` / прокси-DNS:** `check_network_diagnostics` теперь выводит системные DNS-серверы, проверяет файл `hosts` на переопределения `googleapis.com` и точно определяет сломанный сторонний DNS-прокси (например, когда `cloudcode-pa.googleapis.com` уходит на не-Google IP, а `daily-cloudcode-pa.googleapis.com` падает с `no such host`).

### Fixed
- **Убран ложный авто-отчёт при собственной горячей замене:** во время планового перезапуска `language_server.exe` ставится короткая метка (`hotswap.ts`), поэтому живой монитор больше не воспринимает свой же перезапуск как аварию и не перезатирает буфер обмена.
- **Точная классификация `[auth-status] ... valid=false`:** разделены сетевые ошибки (`net_error=dns reason=transient` → DNS/сеть), отказы `http_status=403` (`API_HTTP_403_BLOCK`) и реальные региональные блокировки (`reason=ineligible`).
- **Убран шум из логов и отчётов:** отфильтрованы `wsl.exe --list --verbose` на Windows 10 без WSL, штатное состояние до входа (`You are not logged into Antigravity`, `has_token=false`, `admin controls not applicable`) и устаревшие логи удалённой `Antigravity IDE` (когда `status=not_found`).

## [2.5.1] - 2026-12-03

### Fixed
- **Исправлен сбой запуска окна GUI (`bad screen distance "10 4"`):** кортежи вертикальных отступов `pady=(...)` перенесены из конструктора `tk.Frame` в `.pack(fill="x", pady=(...))`.
- Добавлен автоматический UI-тест построения полного окна `DePatchWindow`, рендеринга карточек, покомпонентной загрузки и баннера обновлений.

## [2.5.0] - 2026-12-03

### Added
- **Самообновление DePatch в 1 клик прямо из GUI:** при выходе новой версии кнопка **«Обновить»** в верхнем баннере скачивает релиз с GitHub с индикацией прогресса, проверяет SHA-256 (по `SHA256SUMS.txt`), безопасно заменяет бинарник/файлы (Windows, Linux, macOS) и автоматически перезапускает приложение.
- **Автозапуск Antigravity после обработки:** новая опция `Автозапуск Antigravity после обработки` (включена по умолчанию, сохраняется в `~/.depatch/config.json`) автоматически запускает обработанный клиент (Antigravity 2.0 / IDE) без прав администратора, а при горячей замене `language_server.exe` позволяет Electron обновить открытое окно на лету.
- **Отслеживание обновлений Antigravity в умных логах и отчётах:** фиксируются события `[AutoUpdater]` (доступно обновление, скачивание, скачано) и смена версий `vX → vY` в `guard.log`, `session_trace.log` и разделе «История обновлений Antigravity 2.0» диагностического отчёта.
- **Горячая замена занятого `language_server.exe` на Windows:** NTFS rename + перезапуск только `language_server` (Electron `[Auto-Restart]` сам перезагружает окно) — `Update Guard` теперь восстанавливает доступ сразу после обновления даже при открытом Antigravity 2.0.

### Changed
- Интервал фоновой проверки `Update Guard` ускорен с 15 до 3 секунд (с ожиданием стабилизации файла во время записи обновления и автоматической миграцией старых задач Планировщика Windows).

### Fixed
- **Исправлен визуальный баг состояния загрузки карточек в GUI:** при нажатии кнопки обработки/отката на одном компоненте анимируется и переходит в состояние загрузки **только выбранная карточка**, а соседние карточки больше не выглядят загружающимися одновременно.
- Улучшена классификация ошибок в умных отчётах: `reason=ineligible` и `get_auth_status valid=false` отнесены к региональным ограничениям, а старые ошибки из `session_trace.log` не дают ложных предупреждений после успешного входа.

## [2.4.1] - 2026-12-03

### Changed
- **Умные логи включены автоматически по умолчанию:** монитор запуска, входа и чата стартует сразу при открытии DePatch (локально, без отправки в сеть), а в окне осталась только компактная кнопка **«Выкл. логи»** на случай, если нужно отключить (`monitor_opt_out` в `~/.depatch/config.json`).

### Fixed
- **Убрано дублирование строк в логах:** добавлены межпроцессная блокировка (`monitor.lock`) и 3-секундная дедупликация событий, чтобы при открытии нескольких копий DePatch строки не писались по два раза.
- Добавлена точная обработка `[auth-status] rpc=get_auth_status valid=true` (успех) и `valid=false` (ошибка доступа/региона).

## [2.4.0] - 2026-12-03

### Added
- **Глубокий разбор `language_server.log` (glog) для Antigravity 2.0:** теперь отслеживаются не только запуск и `AuthBootstrap`, но и реальный результат авторизации (`Auth succeeded`, `[auth-status] has_token=true/false`), отказы по региону и eligibility (`This account is not eligible`, `location_not_eligible`, `ccpa_ineligible`, HTTP 400/500/`#3501`), запросы CloudCode API (`loadCodeAssist`, `onboardUser`, `fetchAvailableModels`) и появление/работа чата (`[Summaries] reconcile`, `streamGenerateContent`).
- **Сквозная хронология монитора (`~/.depatch/session_trace.log`):** сохраняет все события и пойманные ошибки даже после перезапуска Antigravity (который очищает `language_server.log`), чтобы в одном отчёте была видна и ошибка до обработки, и успешный вход после.
- **Анонимный технический профиль устройства (`collect_device_profile`):** ОС и сборка, форм-фактор и модель устройства, CPU, RAM, режим запуска, локаль, наличие прокси и тип сборки Antigravity (`app.asar` vs Rudex `app/`) — строго локально, без серийных номеров, HWID, MAC, имени ПК и личных данных.
- **Очистка логов:** кнопка **«Очистить»** в GUI, флаг `--clear-logs` и пункт `[17]` в CLI сбрасывают `guard.log` и `session_trace.log`.

### Fixed
- Исправлена фильтрация `language_server.log`: безвредный шум (`defaults.go:713 cs path /usr/bin/cs invalid`, `llm_monitor.go`) больше не попадает в ошибки, а важные `I`/`W`/`E`/`F`-события авторизации, региона и чата больше не отбрасываются.
- Санитайзер больше не скрывает служебные булевы флаги `has_token=true/false`, при этом по-прежнему полностью вырезает реальные токены, JWT, e-mail, `conversationId`/`cascade_id` и имя пользователя ОС.

## [2.3.1] - 2026-12-03

### Changed
- Убрано лишнее упоминание «и Gemini» из заголовков GUI/CLI, `version.txt`, `pyproject.toml`, скриптов установки, `README` и релизных заметок — DePatch работает исключительно с семейством **Google Antigravity** (`2.0`, `IDE`, `CLI agy`, расширение VS Code).

## [2.3.0] - 2026-12-03

### Added
- **Умные логи и диагностика запуска/входа Antigravity (`patcher/core/diagnostics.py`):** отслеживание этапов запуска и авторизации Antigravity 2.0 и Antigravity IDE (`--diagnose`, `--watch-launch`, кнопки **«Отследить вход»**, **«Копировать отчёт»** и **«Сохранить лог...»** в GUI), классификация ошибок (новая сборка, HTTP 400/500/#3501, DNS/SSL, сбой этапов), автоматическое скрытие токенов, e-mail и имени пользователя ОС, сохранение в `~/.depatch/reports/` и копирование в буфер обмена (в том числе автоматически при ошибках).
- Полноценная инфраструктура open-source репозитория для разработчиков: `pyproject.toml`, `.editorconfig`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `NOTICE`, `CHANGELOG.md`, `README.en.md` и архитектурная документация `docs/ARCHITECTURE.md`.
- Структурированные шаблоны GitHub Issues (баг-репорт, новая сборка / сигнатура, запрос функции), шаблон Pull Request и конфигурация Dependabot.
- Поддержка установки через `pip install .` с консольной точкой входа `depatch` и запуском через `python -m patcher`.
- Файл `source/patcher/manager/__init__.py` для корректной упаковки всех подмодулей.
- Дополнительные юнит-тесты целостности метаданных, синхронизации версий и чистоты исходного кода.

### Changed
- CI workflow (`build-python.yml`) теперь автоматически запускает тесты при каждом `push` в `main` (при этом сборка бинарников выполняется только на тегах и при ручном запуске).
- Удалено упоминание локального имени пользователя из тестового примера пути в `tests/test_patcher.py`.

## [2.2.1] - 2026-12-03

### Added
- Сохранение 1-click бинарников прямо в папку **Загрузки** (`Downloads`) на Windows, Linux и macOS с мгновенным повторным запуском без лишнего скачивания до выхода нового релиза.
- Точечная запись бинарных правок по смещению на Windows (`<2 мс` вместо полной перезаписи 200 МБ файла).
- Встроенная диагностика сети (`check_network_diagnostics`) для выявления ошибок DNS (`no such host`) и доступности TCP:443 до хостов Google API.

### Fixed
- Удалён UTF-8 BOM из `scripts/quick_install_windows.ps1` для совместимости с `irm ... | iex` в Windows PowerShell 5.1.

## [2.2.0] - 2026-12-03

### Added
- Точечный `Update Guard`: защищает только выбранные и обработанные пользователем компоненты (`protected_targets`), автоматически снимая защиту при откате.
- Определение версии Antigravity 2.0 из распакованного `resources/app/package.json` (совместимость с Rudex).

### Fixed
- Атомарная установка и обновление бинарников в POSIX-установщиках (`mv -f "$TMP_TARGET" "$TARGET"` без ошибки `ETXTBSY`).
- Убрана зависимость PowerShell-установщика от UTF-8 BOM.

## [2.1.0] - 2026-12-03

### Changed
- Браузерный Web UI полностью заменён на чистое нативное десктопное приложение на Tkinter (поддержка HiDPI, тёмный заголовок окна Windows 11, системные диалоги выбора файлов, запуск без консоли).
- `Update Guard` включается по умолчанию при первом запуске (с уважением явного отключения `guard_opt_out`).

### Fixed
- Исправлено экранирование `BUILD_PY` в YAML Linux-задач GitHub Actions.

## [2.0.1] - 2026-12-03

### Added
- Полная русская локализация интерфейса, CLI и логов.
- Лёгкий `stat`-мониторинг в `Update Guard` (проверка `os.stat()` без лишнего чтения больших файлов).
- Автозапуск через Планировщик задач Windows с `RunLevel=HighestAvailable` без UAC-окон.

### Fixed
- Исправлена обработка кодировок консоли Windows (CP866 / UTF-8).

## [2.0.0] - 2026-12-02

### Added
- Ребрендинг проекта в **DePatch**.
- Приоритетная поддержка **Antigravity 2.0** (`language_server`, x64 и ARM64, включая `disp32`-варианты).
- Фоновая авто-защита от обновлений (`Update Guard`) для Windows, Linux и macOS.
- Скрипты установки в 1 клик для Windows, Linux и macOS.

## [1.3.8] - 2026-12-02

### Added
- Кроссплатформенные лаунчеры (`run_windows.bat`, `run_ubuntu.sh`, `run_linux.sh`, `run_macos.command`), набор юнит-тестов и GitHub Actions CI/CD для Windows, Linux и macOS.

[Unreleased]: https://github.com/Ivan0967pro/DePatch/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/Ivan0967pro/DePatch/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Ivan0967pro/DePatch/compare/v1.2.0...v1.5.0
[1.2.0]: https://github.com/Ivan0967pro/DePatch/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Ivan0967pro/DePatch/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/Ivan0967pro/DePatch/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Ivan0967pro/DePatch/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Ivan0967pro/DePatch/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Ivan0967pro/DePatch/releases/tag/v1.0.0
[2.6.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.6.0...v2.6.1
[2.6.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.5.2...v2.6.0
[2.5.2]: https://github.com/Ivan0967pro/DePatch/compare/v2.5.1...v2.5.2
[2.5.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.5.0...v2.5.1
[2.5.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.4.1...v2.5.0
[2.4.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.3.1...v2.4.0
[2.3.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/Ivan0967pro/DePatch/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/Ivan0967pro/DePatch/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/Ivan0967pro/DePatch/compare/v1.3.8...v2.0.0
[1.3.8]: https://github.com/Ivan0967pro/DePatch/releases/tag/v1.3.8
