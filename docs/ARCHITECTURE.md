# Архитектура DePatch

Документ описывает внутреннее устройство **DePatch** (`v1.5.0`) для разработчиков, которые хотят добавлять поддержку новых сборок Google Antigravity, улучшать GUI/CLI или разбираться в механизмах быстрого бинарного анализа и безопасного обновления файлов.

## Обзор слоёв

```text
                ┌──────────────────────────────────────────────────────┐
                │          source/main.py / patcher/__main__.py        │
                │   CLI-флаги, single-instance lock, UAC/sudo, режим   │
                └───────────────────┬──────────────────┬───────────────┘
                                    │                  │
                        ┌───────────▼────┐      ┌──────▼───────────┐
                        │   gui/app.py   │      │      cli.py      │
                        │  Tkinter GUI   │      │   Консоль TUI    │
                        └───────────┬────┘      └──────┬───────────┘
                                    │                  │
                ┌───────────────────▼──────────────────▼───────────────┐
                │                     patcher/core/                    │
                │ engine.py │ config.py │ network.py │ guard │ diag │ cleanup │
                └───────────────────┬──────────────────┬───────────────┘
                                    │                  │
       ┌──────────────┬─────────────▼──┐        ┌──────▼────────┬──────────────┐
       │   manager/   │      ide/      │        │     agy/      │   vscode/    │
       │    AG 2.0    │ main.js + hub  │        │ CLI & --hub   │ ext + remote │
       └──────────────┴────────────────┘        └───────────────┴──────────────┘
                                    │
                ┌───────────────────▼──────────────────────────────────┐
                │                    patcher/utils/                    │
                │ binary, atomic, file, admin, version, update, console│
                └──────────────────────────────────────────────────────┘
```

## Приоритет целевых компонентов (`TARGET_ORDER`)

Цели обнаруживаются и обрабатываются в фиксированном порядке (`source/patcher/core/engine.py`):

1. **`manager` — Antigravity 2.0 (`language_server` / `language_server.exe`)**
   - Модули: `patcher/manager/discovery.py`, `patcher/manager/patcher.py`
   - Поиск версии поддерживает как стандартный `resources/app.asar`, так и распакованный `resources/app/package.json` (совместимость с Rudex).
   - Использует двухгейтовую схему (`MANAGER_GATE` для `hasValidAuth=true` + `ONBOARD_GATE` для обхода ошибки `OnboardUser` / `UNSUPPORTED_LOCATION`) с сигнатурами для `x64` (`disp8` и `disp32`) и `ARM64` (стандартный и расширенный прологи) и резолвером Go `pclntab` (`(*PersonalAuthValidator).Validate`, `ValidateAndOnboardAccount`).
   - Расширение бэкапа: `.agybak`.
2. **`ide` — Antigravity IDE (`out/main.js` + встроенный `extensions/agy` + `--hub`)**
   - Модули: `patcher/ide/discovery.py`, `patcher/ide/patcher.py`
   - Применяет устойчивый regex для `resetIsTierGCPTos(), <receiver>.isGoogleInternal` в `out/main.js`, обрабатывает встроенное расширение `resources/app/extensions/agy/vscode/extension.js` (v2.8+/v2.9+), предзагруженные обновления Windows InnoSetup (`_/resources/app/...`) и сопутствующий бинарь `~/.gemini/bin/agy[.exe]` (`--hub`), а также очищает кэши `CachedData`, `Code Cache/js` и `CachedProfilesData`.
   - Расширение бэкапа: `.bak` (для `main.js`), `.vscodebak` (для встроенного `extension.js`), `.agybak` (для `agy`).
3. **`agy` — Antigravity CLI и Hub-бинарь (`agy` / `agy.exe`)**
   - Модули: `patcher/agy/discovery.py`, `patcher/agy/patcher.py`
   - Патчит полный набор из трёх гейтов (`CLI_GATE` + `--hub` `MANAGER_GATE` + `ONBOARD_GATE`) для `x64` и `ARM64` (`w1`, `w2`, `w4`).
   - На POSIX при необходимости синхронизирует копию в пользовательский `bin`; на Windows поддерживает горячую замену занятого `agy.exe`.
   - Расширение бэкапа: `.agybak`.
4. **`vscode` — Расширение Google Antigravity для VS Code и SSH Remote**
   - Модули: `patcher/vscode/discovery.py`, `patcher/vscode/patcher.py`
   - Обрабатывает `extension.js` / `vscode/extension.js` (ранний перехват `/*DEPATCH_VSCODE_V2*/` для Closure-минифицированных сборок v1.12+ с защитой от перезаписи `sameVersionRebuild`, а также двухчастный патч для предыдущих версий) + сопутствующий бинарь `~/.gemini/bin/antigravity` / `agy`.
   - Сортирует версии расширений семантически и поддерживает стандартные установки VS Code, Snap, Flatpak и удалённые серверы `~/.antigravity-ide-server`.
   - Расширение бэкапа: `.vscodebak` (для JS) и `.agybak` (для бинаря).

## Быстрый бинарный анализ и безопасная модификация

### Парсер секций и кэш смещений (`patcher/utils/binary.py`, `engine.py`)
- **Парсер исполняемых секций (`<0.2 мс`):** разбирает заголовки PE (`x64`/`ARM64`), ELF64 (`x64`/`ARM64`) и Mach-O (`x64`/`ARM64` и Fat `universal2`), сканируя только исполняемые секции (`.text` / `__TEXT,__text`) вместо всего ~210-МБ файла и отфильтровывая гейты чужой архитектуры.
- **Резолвер Go `pclntab`:** поддерживает Go 1.16–1.24+ для точного сужения поиска сигнатур до границ целевой функции при возможных коллизиях в новых сборках.
- **Дисковый кэш смещений (`~/.depatch/scan_cache.json`):** при повторных проверках GUI, `--status` и `Update Guard` сверяет окно байтов вокруг известных смещений за `~5 мс` без полного `mmap`.

### Сопоставление сигнатур (`Gate` / `MultiGate`) и запись на диск
- Перед записью проверяется уникальность совпадения: если сигнатура найдена более одного раза вне целевой функции, операция прерывается (`LookupError`).
- Если уже активно состояние `patched`, повторная запись пропускается (идемпотентность), а исходный чистый бэкап `.agybak` сохраняется.
- `validate_patch_params()` в `patcher/utils/atomic.py` проверяет границы смещений, неизменность длины и точное совпадение `orig`.
- **Windows:** `engine._write_binary_patches()` выполняет точечную запись по смещению (`seek` + `write` + `fsync`, `<2 мс`), а если `language_server.exe` или `agy.exe` занят открытым приложением — применяет горячую NTFS-замену через переименование занятого файла (`FILE_SHARE_DELETE`) с меткой `hotswap.ts`.
- **Linux / macOS:** используется потоковая запись `atomic_patch_file_posix()` (`~4 МБ` RAM) и `atomic_replace_posix()` — защита от симлинков, запись во временный файл в том же каталоге, `fsync`, перенос владельца и прав (`fchown`/`fchmod`), `os.replace()` и `fsync` каталога. На macOS дополнительно вызываются `ensure_macos_writable()` и ad-hoc переподпись `codesign`.

## Фоновый Update Guard (`patcher/core/guard.py`)

Update Guard круглосуточно отслеживает обновления выбранных компонентов и параллельно ведёт фоновый сбор умных логов:

- **Хранение состояния:** `~/.depatch/config.json` (`paths`, `protected_targets`, `guard_interval_sec`, `guard_opt_out`, `monitor_opt_out`, `auto_launch`), `~/.depatch/guard.pid`, `~/.depatch/guard.stop`, `~/.depatch/guard.log`.
- **Выборочная защита (`protected_targets`):** цели добавляются при обработке (`mark_target_protected`) и снимаются при откате (`unmark_target_protected`).
- **Минимальная нагрузка (интервал 3 с):** `run_guard_loop()` снимает лёгкий `os.stat()` отпечаток `(st_size, st_mtime_ns)`, дожидается стабилизации файла во время обновления и учитывает лимит перезапусков Electron.
- **Автозапуск ОС:**
  - **Windows:** задача Планировщика `DePatchUpdateGuard` (`RunLevel=HighestAvailable`, `PT0S`, без UAC-окон) с резервным `.vbs` в автозагрузке.
  - **Linux / Ubuntu:** `systemd --user` (`depatch-guard.service`) с резервным XDG Autostart (`depatch-guard.desktop`).
  - **macOS:** `LaunchAgent` (`com.ivan0967pro.depatch.guard.plist`).

## Диагностика, ремонт DNS, очистка и удаление

- **Умная диагностика (`patcher/core/diagnostics.py`):** локально анализирует сессии `Antigravity/logs/main.log`, glog `language_server.log` и `Antigravity IDE/logs/<session>/`, фиксирует события `[AutoUpdater]`, SSH Remote и ошибки авторизации/сети, ведёт `~/.depatch/session_trace.log`, сохраняет отчёты в `~/.depatch/reports/` и копирует их в буфер обмена после очистки токенов, e-mail и путей пользователя через `sanitize_text()`.
- **Ремонт и откат DNS / `hosts` (`engine.py`, `--fix-dns` / `--restore-dns`):** параллельно проверяет системные DNS и `hosts` (включая loopback-перехваты `127.x` / `0.0.0.0`), бережно комментирует конфликтующие строки с бэкапом `~/.depatch/hosts.depatch.bak` и при необходимости переключает DNS активного адаптера на `1.1.1.1 / 8.8.8.8` с сохранением `~/.depatch/dns_backup.json`.
- **Очистка следов прошлых патчеров (`patcher/core/cleanup.py`, `--cleanup`):** удаляет устаревшие задачи автозапуска (`OpenAGPatcher*`, `EligibilityPatcher*`), процессы, ярлыки и временные файлы, не затрагивая рабочие бэкапы DePatch.
- **Полное удаление (`patcher/core/uninstall.py`, `--uninstall`):** с подтверждением останавливает `Update Guard`, опционально откатывает целевые приложения и DNS/hosts, удаляет автозапуск, ярлыки, `~/.depatch` и исполняемые файлы.
- **Самообновление (`patcher/utils/update.py`):** проверяет релизы через GitHub API с фоллбэком на 302-редирект `/releases/latest` (обход rate-limit), сверяет `SHA256SUMS.txt`, защищает от даунгрейда по PE `FileVersion`, синхронизирует ярлыки (`.lnk`, `.desktop`, `DePatch.command`) и перезапускает окно.

## Точки входа, скрипты и упаковка

- `source/patcher/__main__.py` — единый диспетчер аргументов (`--gui`, `--cli`, `--patch-all`, `--status`, `--diagnose`, `--fix-dns`, `--restore-dns`, `--watch-launch`, `--clear-logs`, `--cleanup [--clean-hosts]`, `--guard`, `--guard-once`, `--uninstall`, `--no-color`, `--skip-update-check`, `-v/--version`, `-h/--help`).
- `source/main.py` — точка входа для лаунчеров (`run_windows.bat`, `run_linux.sh`, `run_ubuntu.sh`, `run_macos.command`) и PyInstaller (`source/DePatch_Windows_x64.spec`).
- `scripts/quick_install_windows.ps1`, `scripts/quick_install_linux.sh`, `scripts/quick_install_macos.sh` — 1-click установщики с проверкой `SHA256SUMS.txt`, созданием ярлыков и мгновенным запуском.
- `pyproject.toml` — PEP 621 конфигурация пакета `depatch` (`pip install .`).
- `.github/workflows/build-python.yml` — матрица тестов на Ubuntu, Windows и macOS (включая проверку синтаксиса `bash -n`, `LF` и AST PowerShell 5.1 `Parser::ParseFile`) и сборка релизов для Windows (`x64`/`arm64`), Linux (`x64`/`arm64`) и macOS (`universal2`) с генерацией `SHA256SUMS.txt`.
