<div align="center">

# 🔑 Open AG Patcher (`v1.3.8`)

**Кроссплатформенный опенсорс-патчер для Antigravity IDE, Antigravity 2.0 (`language_server`), Antigravity CLI (`agy`) и расширения Antigravity для VS Code**

[![Version](https://img.shields.io/github/v/release/Ivan0967pro/open-antigravity-patcher?style=for-the-badge&color=brightgreen)](https://github.com/Ivan0967pro/open-antigravity-patcher/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/open-antigravity-patcher/total?style=for-the-badge&color=blue)](https://github.com/Ivan0967pro/open-antigravity-patcher/releases)
[![Python](https://img.shields.io/badge/Python-3.10+-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)](https://www.python.org/)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Ubuntu%20%7C%20Linux%20%7C%20macOS-informational?style=for-the-badge)](#-быстрый-запуск-на-всех-системах)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](./LICENSE)

Снимает региональные ограничения в продуктах Google Antigravity без VPN и без смены региона аккаунта Google.

</div>

---

## 📦 Готовые файлы в Releases (Windows / Ubuntu / Linux / macOS)

Скачайте готовую сборку или пакет запуска для вашей ОС на странице [**Releases**](https://github.com/Ivan0967pro/open-antigravity-patcher/releases/latest):

| Система | Автономный файл (без Python) | Пакет запуска из исходников |
|---|---|---|
| **Windows x64** | `Open_AG_Patcher_Windows_x64.exe` | `Open_AG_Patcher_Windows.zip` (`run_windows.bat`) |
| **Windows ARM64** | `Open_AG_Patcher_Windows_arm64.exe` | `Open_AG_Patcher_Windows.zip` (`run_windows.bat`) |
| **Ubuntu / Debian (x64)** | `Open_AG_Patcher_Linux_x64` | `Open_AG_Patcher_Ubuntu_Linux.tar.gz` (`run_ubuntu.sh` + `install_ubuntu.sh`) |
| **Ubuntu / Linux (ARM64)** | `Open_AG_Patcher_Linux_arm64` | `Open_AG_Patcher_Ubuntu_Linux.tar.gz` (`run_linux.sh`) |
| **macOS (Intel + Apple Silicon)** | `Open_AG_Patcher_macOS` (`universal2`) | `Open_AG_Patcher_macOS.tar.gz` (`run_macos.command`) |

---

## ⚡ Быстрый запуск на всех системах

В корне репозитория находятся готовые лаунчеры — они работают даже на «чистой» системе без `pip` и `packaging` (встроенный парсер версий + корректная работа с PEP 668 в Ubuntu 23.04+/24.04+):

### 🪟 Windows
```powershell
.\run_windows.bat
```
*(или двойной клик по `run_windows.bat` / `Open_AG_Patcher_Windows_x64.exe`)*

### 🐧 Ubuntu / Debian
Быстрый запуск:
```bash
chmod +x run_ubuntu.sh && ./run_ubuntu.sh
```
Установка в систему (добавляет команду `open-ag-patcher` в `~/.local/bin` и ярлык в меню приложений Ubuntu):
```bash
chmod +x scripts/install_ubuntu.sh && ./scripts/install_ubuntu.sh
```

### 🐧 Другие Linux (Fedora / Arch / openSUSE)
```bash
chmod +x run_linux.sh && ./run_linux.sh
```

### 🍎 macOS (Intel / Apple Silicon)
```bash
chmod +x run_macos.command && ./run_macos.command
```
*(либо двойной клик по `run_macos.command` в Finder)*

### Аргументы командной строки
```bash
./run_ubuntu.sh --status              # показать найденные цели и статус без открытия меню
./run_ubuntu.sh --version             # показать версию патчера
./run_ubuntu.sh --help                # справка по параметрам
./run_ubuntu.sh --skip-update-check   # пропустить проверку обновлений GitHub при старте
./run_ubuntu.sh --no-color            # отключить ANSI-цвета
./run_ubuntu.sh /path/to/target       # передать путь к приложению/бинарнику напрямую
```

---

## 🌟 Возможности `v1.3.8`

- **Antigravity IDE** — патч `isGoogleInternal` в `main.js` + очистка compile-кэша (`CachedData` / `Code Cache/js`), резервная копия `.bak` и откат.
- **Antigravity 2.0 (`language_server`)** — бинарный патч `hasValidAuth=true` по сигнатурам **x86-64** и **ARM64** через `MultiGate` с атомарной заменой на POSIX (`atomic_replace_posix`).
- **Antigravity CLI (`agy`)** — бинарный патч экрана «Eligibility Check» для **x86-64** и всех **ARM64**-вариантов (`w1`, `w2`, `w4`).
- **Antigravity VS Code Extension** — патч `extension.js` (`google.google-antigravity-*`) + автоматический патч и восстановление бинаря `~/.gemini/bin/antigravity` (`agy`).
- **Надёжная работа под Ubuntu / Linux / macOS / Windows:**
  - **Windows:** автопоиск через реестр / Scoop / AppData, UAC-повышение.
  - **Ubuntu / Linux:** автопоиск в `/usr/share`, `/usr/lib`, `/opt`, `~/.local/share`, Snap/Flatpak VS Code, резолв симлинков из `PATH`, чтение версий `dpkg`/`rpm` (включая эпохи и суффиксы вроде `1:2.5.5-1ubuntu1`), корректное сохранение прав реального пользователя при `sudo`, безопасное завершение целевых процессов без риска закрыть сам патчер.
  - **macOS:** автоматическое снятие `uchg`/`com.apple.quarantine` (`ensure_macos_writable`) и ad-hoc переподпись `.app` и бинарей через `/usr/bin/codesign`.
- **100% обратимость:** автоматические бэкапы (`.bak`, `.agybak`, `.vscodebak`) и восстановление в один клик из меню.

---

## 🚀 Меню программы

1. Закройте Antigravity / VS Code.
2. Запустите лаунчер или автономный файл для вашей ОС.
3. Выберите нужный пункт:

| Пункт меню | Описание |
|---|---|
| **PATCH** | |
| `1` Antigravity IDE patch | Патч `main.js` Antigravity IDE (`isGoogleInternal`) |
| `2` Antigravity 2.0 patch | Бинарный патч `language_server` (`hasValidAuth=true`) |
| `3` Antigravity CLI (agy) patch | Бинарный патч `agy` / `agy.exe` (x64 + ARM64) |
| `4` Antigravity VS Code Patch | Патч `extension.js` + бинаря в `~/.gemini/bin` |
| **RESTORE** | |
| `5` Antigravity IDE | Восстановить `main.js` из `.bak` |
| `6` Antigravity 2.0 | Восстановить `language_server` из `.agybak` |
| `7` Antigravity CLI | Восстановить `agy` из `.agybak` |
| `8` Antigravity VS Code extension | Восстановить `extension.js` (и бинарь `~/.gemini/bin`) из бэкапа |
| **TOOLS** | |
| `9` Check for updates | Проверить наличие новой версии в GitHub Releases |
| `10` Open GitHub repository | Открыть репозиторий проекта |
| `11` Select custom path | Задать путь вручную (IDE / 2.0 / CLI / VS Code JS / VS Code agy) |
| `12` About program | Информация о программе и атрибуция |
| **`0` Exit** | Выход |

---

## ⚠️ Частые ошибки API

- **HTTP 500 Internal Server Error** — серверная ошибка Google/аккаунта, локальный патч на неё не влияет (требуется другой аккаунт или подписка).
- **HTTP 400 Bad Request (`User location is not supported for the API use`)** — Google детектирует IP/регион: проверьте, применён ли патч IDE (`1`), смените аккаунт/VPN или DNS ([Xbox DNS](https://xbox-dns.ru/), [dns.malw.link](https://info.dns.malw.link/), [GeoHide](https://dns.geohide.ru:8443/)).
- **Antigravity CLI `#3501` (`You do not have a valid license of this product`)** — серверная проверка лицензии аккаунта Google API; локальный патч снимает только клиентский экран eligibility.

---

## 🍎 Особенности macOS

После изменения файлов внутри `.app` патчер автоматически снимает immutable-флаги/карантин и выполняет ad-hoc переподпись (`/usr/bin/codesign --force --sign -`).
Убедитесь, что установлены **Xcode Command Line Tools**:
```bash
xcode-select --install
```
При ошибке `Operation not permitted` выдайте терминалу **Full Disk Access** в Системных настройках и запустите через `sudo ./run_macos.command`.

---

## 🛠️ Сборка автономных бинарников

Готовые скрипты создают бинарник и `.sha256` в `source/dist/`:

- **Windows (PowerShell):** `.\scripts\build_windows.ps1`
- **Ubuntu / Linux (x64 / arm64):** `./scripts/build_linux.sh`
- **macOS (universal2):** `./scripts/build_macos.sh`

GitHub Actions workflow [`.github/workflows/build-python.yml`](.github/workflows/build-python.yml) при пуше тега `v*` автоматически прогоняет тесты на Ubuntu/Windows/macOS, собирает бинарники под все 5 архитектур и публикует GitHub Release с `SHA256SUMS.txt`.

---

## 🧪 Тесты

```bash
python3 -m unittest discover -s tests -v
```

---

## 📁 Структура проекта

- `run_windows.bat` — запуск на Windows.
- `run_ubuntu.sh` — запуск на Ubuntu / Debian.
- `run_linux.sh` — универсальный запуск на Linux.
- `run_macos.command` — запуск на macOS.
- `scripts/` — установщик Ubuntu (`install_ubuntu.sh`) и скрипты сборки (`build_windows.ps1`, `build_linux.sh`, `build_macos.sh`).
- `source/main.py` — точка входа CLI.
- `source/patcher/` — модули патчера (`constants.py`, `cli.py`, `utils/`, `ide/`, `manager/`, `agy/`, `vscode/`).
- `tests/` — юнит-тесты (`unittest`).

---

## 📜 Лицензия и атрибуция

Проект распространяется под лицензией **GPL-3.0** ([`LICENSE`](LICENSE)).

Основан на опенсорс-разработках **Open AG Patcher** ([AvenCores](https://t.me/avencoresyt)) и [eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher) (MIT).
