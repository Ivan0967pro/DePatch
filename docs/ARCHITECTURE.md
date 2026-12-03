# Архитектура DePatch

Документ описывает внутреннее устройство **DePatch** для разработчиков, которые хотят добавлять поддержку новых сборок, улучшать GUI/CLI или разбираться в механизмах безопасного обновления файлов.

## Обзор слоёв

```text
                ┌──────────────────────────────────────┐
                │   source/main.py / patcher/__main__  │
                │   CLI-флаги, UAC/sudo, выбор режима  │
                └──────────────┬──────────┬────────────┘
                               │          │
                   ┌───────────▼──┐    ┌──▼────────────┐
                   │ gui/app.py   │    │    cli.py     │
                   │ Tkinter GUI  │    │ Консоль TUI   │
                   └───────────┬──┘    └──┬────────────┘
                               │          │
                ┌──────────────▼──────────▼────────────┐
                │          patcher/core/               │
                │  engine.py (API)  │  guard.py (демон)│
                └──────────────┬──────────┬────────────┘
                               │          │
      ┌────────────┬───────────▼──┐    ┌──▼───────────┬────────────┐
      │  manager/  │     ide/     │    │     agy/     │  vscode/   │
      │  AG 2.0    │  main.js     │    │  CLI (agy)   │ ext + bin  │
      └────────────┴──────────────┘    └──────────────┴────────────┘
                               │
                ┌──────────────▼───────────────────────┐
                │            patcher/utils/            │
                │ atomic, file, admin, version, update │
                └──────────────────────────────────────┘
```

## Приоритет целевых компонентов (`TARGET_ORDER`)

Цели обнаруживаются и обрабатываются в фиксированном порядке (`source/patcher/core/engine.py`):

1. **`manager` — Antigravity 2.0 (`language_server` / `language_server.exe`)**
   - Модули: `patcher/manager/discovery.py`, `patcher/manager/patcher.py`
   - Поиск версии поддерживает как стандартный `resources/app.asar`, так и распакованный `resources/app/package.json` (совместимость с Rudex).
   - Использует `MultiGate` с сигнатурами для `x64` (`disp8` и `disp32`) и `ARM64` (обычный и расширенный пролог).
   - Расширение бэкапа: `.agybak`.
2. **`ide` — Antigravity IDE (`main.js`)**
   - Модули: `patcher/ide/discovery.py`, `patcher/ide/patcher.py`
   - Применяет устойчивый regex для выражения `resetIsTierGCPTos(), <receiver>.isGoogleInternal` и очищает каталоги `CachedData` и `Code Cache/js`, чтобы V8/Electron перекомпилировал обновлённый JS.
   - Расширение бэкапа: `.bak`.
3. **`agy` — Antigravity CLI (`agy`)**
   - Модули: `patcher/agy/discovery.py`, `patcher/agy/patcher.py`
   - Бинарный поиск по `MultiGate` для `x64` и `ARM64` (`w1`, `w2`, `w4`).
   - На POSIX при необходимости синхронизирует копию в пользовательский `bin`.
   - Расширение бэкапа: `.agybak`.
4. **`vscode` — Расширение Google Antigravity для VS Code**
   - Модули: `patcher/vscode/discovery.py`, `patcher/vscode/patcher.py`
   - Обрабатывает `extension.js` (две независимые идемпотентные части: предотвращение повторного скачивания существующего бинаря и `isChannelChanged = false`) + сопутствующий бинарь `~/.gemini/bin/antigravity` через логику `agy`.
   - Поддерживает стандартную установку VS Code, Snap и Flatpak.
   - Расширение бэкапа: `.vscodebak` (для JS) и `.agybak` (для бинаря).

## Механизм безопасной модификации

### Сопоставление сигнатур (`Gate` / `MultiGate`)
- Перед записью проверяется уникальность совпадения: если бинарная сигнатура найдена более одного раза, операция прерывается (`LookupError`), чтобы не повредить файл.
- Если найдено состояние `patched`, повторная запись пропускается (идемпотентность).
- `validate_patch_params()` в `patcher/utils/atomic.py` проверяет границы смещений, сохранение размера файла и (при наличии `orig`) точное совпадение исходных байтов.

### Резервные копии и запись на диск
- **Бэкапы:** создаются через `shutil.copy2` до первого изменения; если оригинал обновился и отличается от старого бэкапа, бэкап обновляется перед новой операцией.
- **Windows:** для больших бинарников `engine._write_binary_patches()` выполняет точечную запись по смещению (`seek` + `write` + `fsync`, < 2 мс вместо переписывания ~200 МБ).
- **Linux / macOS:** используется `atomic_replace_posix()` — запрет работы с симлинками, запись во временный файл в том же каталоге, `fsync` файла, перенос прав/владельца (`fchown`/`fchmod`), `os.replace()` и `fsync` каталога. На macOS дополнительно снимаются флаги защиты записи (`ensure_macos_writable`) и выполняется ad-hoc переподпись `codesign`.

## Фоновый Update Guard (`patcher/core/guard.py`)

Update Guard отслеживает обновления продуктов Google Antigravity и восстанавливает состояние только для тех компонентов, которые выбрал пользователь:

- **Хранение состояния:** `~/.depatch/config.json` (`paths`, `protected_targets`, `guard_interval_sec`, `guard_opt_out`), `~/.depatch/guard.pid`, `~/.depatch/guard.log`.
- **Выборочная защита (`protected_targets`):** добавление цели происходит при её обработке (`mark_target_protected`), удаление — при откате (`unmark_target_protected`). Невыбранные приложения не затрагиваются.
- **Минимальная нагрузка на CPU/диск:** основной цикл `run_guard_loop()` снимает лёгкий отпечаток `(st_size, st_mtime_ns)` через `os.stat()` и запускает полное сканирование только при изменении файлов, списка защищённых целей или после временной блокировки файла.
- **Интеграция с автозапуском ОС:**
  - **Windows:** задача Планировщика задач `DePatchUpdateGuard` (`RunLevel=HighestAvailable`, без всплывающих UAC-окон и без ограничения времени выполнения `PT0S`), с резервным вариантом через `.vbs` в папке автозагрузки.
  - **Linux / Ubuntu:** юнит `systemd --user` (`depatch-guard.service`) с резервным XDG Autostart (`depatch-guard.desktop`).
  - **macOS:** пользовательский `LaunchAgent` (`com.ivan0967pro.depatch.guard.plist`).

## Умная диагностика и трекер этапов (`patcher/core/diagnostics.py`)

Модуль собирает структурированную телеметрию **строго локально** и помогает быстро передавать отчёт разработчикам при выходе новой сборки или сбое входа:

- **Отслеживание этапов запуска, входа и чата:** разбирает последнюю сессию `Antigravity/logs/main.log` + glog-строки `language_server.log` (запуск, спавн `language_server`, локальный Hub, `AuthBootstrap`, авторизация `Auth succeeded` / `[auth-status]` / отказы по региону и eligibility, CloudCode API `loadCodeAssist`/`onboardUser`/`fetchAvailableModels`, загрузка чата `[Summaries] reconcile` и стрим `streamGenerateContent`) и последнюю сессию `Antigravity IDE/logs/<session>/`.
- **Анонимный профиль устройства (`collect_device_profile`):** фиксирует только общие технические параметры (ОС и сборка, тип/модель устройства, CPU, RAM, локаль, режим запуска, наличие прокси, тип сборки Antigravity) без сбора hostname, имён пользователей, IP/MAC, серийных номеров или HWID.
- **Живой монитор (`watch_antigravity_session`) и очистка логов (`clear_diagnostic_logs`):** следит за новыми строками логов в реальном времени (`--watch-launch` или кнопка «Отследить вход» в GUI), ведёт сквозную хронологию `~/.depatch/session_trace.log` (переживает перезапуски и очистку `language_server.log`) и при появлении ошибки автоматически формирует отчёт, сохраняет его в `~/.depatch/reports/` (ротация до 15 файлов) и копирует в буфер обмена (`CF_UNICODETEXT` на Windows, `pbcopy` на macOS, `wl-copy`/`xclip`/`xsel`/Tkinter на Linux). Кнопка «Очистить» / `--clear-logs` сбрасывает `guard.log` и `session_trace.log`.
- **Санитайзер приватных данных (`sanitize_text`):** перед записью и копированием автоматически вырезает JWT, OAuth/Bearer-токены, API-ключи, адреса e-mail, `conversationId`/`cascade_id` и имя пользователя ОС из путей, сохраняя диагностические булевы флаги (`has_token=true/false`).

## Точки входа и упаковка

- `source/patcher/__main__.py` — единый диспетчер аргументов (`--gui`, `--cli`, `--patch-all`, `--status`, `--guard`, `--guard-once`, `--version`, `--help`).
- `source/main.py` — тонкая обёртка для лаунчеров (`run_*.sh`, `run_windows.bat`) и PyInstaller.
- `pyproject.toml` — стандартная PEP 621 конфигурация для установки через `pip install .` с консольной командой `depatch`.
- `.github/workflows/build-python.yml` — кроссплатформенный CI (тесты на Ubuntu и Windows) и автоматическая сборка релизных артефактов для Windows (`x64`/`arm64`), Linux (`x64`/`arm64`) и macOS (`universal2`) с генерацией `SHA256SUMS.txt`.
