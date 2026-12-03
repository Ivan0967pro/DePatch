# DePatch (`v2.4.0`)

**Русский** | [English](README.en.md)

Нативное десктопное и консольное open-source приложение на русском языке для снятия региональных ограничений в **Google Antigravity 2.0**, **Antigravity IDE**, **Antigravity CLI (`agy`)** и расширении **Antigravity для VS Code** — без VPN, без смены региона аккаунта и без слёта после обновлений.

[![CI](https://img.shields.io/github/actions/workflow/status/Ivan0967pro/DePatch/build-python.yml?branch=main&style=flat-square&label=CI)](https://github.com/Ivan0967pro/DePatch/actions/workflows/build-python.yml)
[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=flat-square&color=2f6feb&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=flat-square&color=34c77b&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square)](#установка-из-исходников-и-для-разработчиков)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-555?style=flat-square)](#установка-и-запуск)
[![License](https://img.shields.io/badge/License-GPL--3.0-555?style=flat-square)](./LICENSE)

---

## Установка и запуск

### Windows 10 / 11

Скачайте [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (или `DePatch_Windows_arm64.exe`) из раздела **Releases** и запустите двойным кликом — сразу откроется окно программы, Python не нужен.

Либо установите одной командой в PowerShell (сохранит `DePatch_Windows_*.exe` в папку **Загрузки**, создаст ярлык на рабочем столе и сразу откроет окно; при повторном запуске команды мгновенно откроет уже скачанный файл без повторной загрузки, пока не выйдет новая версия):
```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```

### Ubuntu / Debian / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```

Скрипт сам определит `x64` или `ARM64`, сохранит бинарник в папку **Загрузки**, создаст команду `~/.local/bin/depatch`, ярлык **DePatch** в меню приложений и запустит окно программы.

### macOS (Intel и Apple Silicon)

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```

Скрипт сохранит `DePatch_macOS` в папку **Загрузки**, снимет `quarantine`, создаст команду `~/.local/bin/depatch` и лаунчер `~/Applications/DePatch.command`.

---

## Как пользоваться

1. Запустите **DePatch** — откроется нативное окно со списком найденных продуктов (на первом месте **Antigravity 2.0**).
2. Нажмите **«Применить ко всем»** или кнопку напротив нужного компонента. Если файл занят запущенным процессом, DePatch сам закроет его при включённой галочке *«Закрывать процессы при блокировке файла»*.
3. **Update Guard включён по умолчанию** — при первом запуске он автоматически добавляется в автозапуск (Планировщик задач Windows без UAC / `systemd --user` на Linux / `LaunchAgent` на macOS) и защищает **только те компоненты, которые вы сами выбрали** (остальные приложения не трогает, а при нажатии «Откатить» снимает компонент с защиты).
4. Запустите Antigravity — готово.

---

## Возможности

- **Нативное окно приложения (без браузера)** — работает локально без открытия вкладок, портов и телеметрии. На Windows поддерживаются HiDPI, тёмный заголовок окна Windows 11, системный выбор файлов и запуск без лишней консоли.
- **Авто-защита от обновлений (`Update Guard`) по умолчанию** — лёгкий фоновый сторож проверяет `os.stat()` без лишней нагрузки на CPU и автоматически восстанавливает доступ (и `codesign` на macOS), если Google обновил приложение.
- **Поддержка всех компонентов Google Antigravity:**
  1. **Antigravity 2.0** (`language_server` — x64 и ARM64, включая `disp32`-сигнатуры новых сборок Go и совместимость с Rudex)
  2. **Antigravity IDE** (`main.js` — `isGoogleInternal` + очистка `CachedData` и `Code Cache/js`)
  3. **Antigravity CLI (`agy`)** — x64 и ARM64 (`w1`, `w2`, `w4`)
  4. **Расширение VS Code** (`google.google-antigravity-*` + бинарь `~/.gemini/bin/antigravity`, включая Snap и Flatpak)
- **Обратимость и безопасность** — перед изменением создаётся резервная копия (`.agybak` / `.bak` / `.vscodebak`), на Windows используется точечная запись по смещению (<2 мс), на Linux/macOS — атомарная замена (`atomic_replace_posix`) и ad-hoc переподпись `codesign`. Откат выполняется одной кнопкой.
- **Встроенная диагностика сети, анонимный профиль устройства и умные логи входа/чата** — проверка DNS и TCP:443, разбор `language_server.log` (успешный вход `Auth succeeded`, `loadCodeAssist`/`fetchAvailableModels`, загрузка чата, а также ошибки региона/eligibility `not eligible` / `location_not_eligible` / HTTP 400 / `#3501`), сохранение хронологии в `session_trace.log` даже при перезапуске Antigravity, анонимный технический профиль устройства (ОС, модель, CPU, RAM — без серийников, HWID и личных данных), плюс кнопки **«Отследить вход»**, **«Копировать отчёт»**, **«Сохранить лог...»** и **«Очистить»** в GUI (и `--diagnose` / `--watch-launch` / `--clear-logs` в CLI).
- **Консольный режим (`--cli`)** — автоматически используется на серверах без графической оболочки или при явном запуске с флагом `--cli`.

---

## Файлы в Releases

Все официальные релизы собираются автоматически в GitHub Actions и сопровождаются контрольными суммами `SHA256SUMS.txt` (подробнее о проверке — в [`SECURITY.md`](SECURITY.md)).

| Платформа | Автономный файл (без Python) | Архив с исходниками и лаунчером |
| --- | --- | --- |
| **Windows x64** | `DePatch_Windows_x64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Windows ARM64** | `DePatch_Windows_arm64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Ubuntu / Linux x64** | `DePatch_Linux_x64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_ubuntu.sh`, `install_ubuntu.sh`) |
| **Ubuntu / Linux ARM64** | `DePatch_Linux_arm64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_linux.sh`) |
| **macOS (Intel + Apple Silicon)** | `DePatch_macOS` (`universal2`) | `DePatch_macOS.tar.gz` (`run_macos.command`) |
| **Контрольные суммы** | `SHA256SUMS.txt` | — |

---

## Установка из исходников и для разработчиков

Работает на **Python 3.10+** (для GUI на Linux нужен системный пакет `python3-tk`):

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch

# Установка как Python-пакета с командой `depatch`:
pip install .
depatch --status

# Или запуск напрямую лаунчером:
# Windows:
.\run_windows.bat

# Ubuntu / Debian (или установка с ярлыком: ./scripts/install_ubuntu.sh):
chmod +x run_ubuntu.sh && ./run_ubuntu.sh

# Другие Linux:
chmod +x run_linux.sh && ./run_linux.sh

# macOS:
chmod +x run_macos.command && ./run_macos.command
```

### Флаги командной строки

```bash
depatch --gui               # открыть нативное десктопное окно (по умолчанию)
depatch --cli               # открыть консольное меню в терминале
depatch --patch-all         # обработать все найденные компоненты без меню
depatch --status            # показать статус всех продуктов Antigravity и Update Guard
depatch --diagnose          # умная диагностика входа Antigravity (отчёт в файл + буфер обмена)
depatch --watch-launch      # отслеживать этапы запуска/входа/чата Antigravity в реальном времени
depatch --clear-logs        # очистить локальный журнал и хронологию монитора
depatch --guard             # запустить фоновый Update Guard
depatch --guard-once        # однократно проверить и восстановить доступ после обновлений
depatch --skip-update-check # отключить проверку обновлений GitHub при запуске
depatch --no-color          # отключить ANSI-цвета в консоли
depatch --version           # показать версию
```

### Сборка и тесты

```bash
# Установка зависимостей для разработки:
pip install -e ".[dev]"

# Проверка компиляции и юнит-тесты:
python3 -m compileall -q source
python3 -m unittest discover -s tests -v

# Локальная сборка бинарника:
.\scripts\build_windows.ps1     # Windows
./scripts/build_linux.sh        # Ubuntu / Linux
./scripts/build_macos.sh        # macOS
```

---

## Документация для разработчиков

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура модулей, сигнатуры `Gate`/`MultiGate`, атомарная запись и жизненный цикл `Update Guard`
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — настройка окружения, правила форматирования скриптов, добавление новых сигнатур и порядок PR
- [`CHANGELOG.md`](CHANGELOG.md) — история релизов и изменений
- [`SECURITY.md`](SECURITY.md) — политика безопасности, проверка `SHA256SUMS.txt` и приватное сообщение об уязвимостях
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — кодекс поведения сообщества
- [`NOTICE`](NOTICE) — лицензионная атрибуция и сторонние компоненты

---

## Частые вопросы (FAQ)

- **Что происходит при обновлении Antigravity?**
  `Update Guard` включён по умолчанию и отслеживает изменение размера и времени модификации файлов (`os.stat()`). Как только обновление перезапишет `language_server` / `main.js` / `agy` / `extension.js`, DePatch автоматически обновит бэкап, восстановит доступ (и подпись `.app` на macOS).
- **Ошибка `HTTP 500` или `#3501 (You do not have a valid license)`?**
  Это серверная ошибка аккаунта на стороне Google API — локальная модификация на неё не влияет (попробуйте другой аккаунт Google).
- **Ошибка `HTTP 400 (User location is not supported)`?**
  Проверьте статус в DePatch и нажмите «Проверить сеть»; если компоненты в порядке, смените DNS ([Xbox DNS](https://xbox-dns.ru/), [dns.malw.link](https://info.dns.malw.link/), [GeoHide](https://dns.geohide.ru:8443/)) или VPN/аккаунт.
- **macOS пишет `Operation not permitted`?**
  Выдайте терминалу **Полный доступ к диску** (*Системные настройки → Конфиденциальность и безопасность → Полный доступ к диску*) и запустите `sudo ./DePatch_macOS`.

---

## Участники (Contributors) и лицензия

- **Ivan0967pro** — автор и мейнтейнер **DePatch**
- **Google Antigravity / Gemini** — разработка, рефакторинг и тестирование (`Co-authored-by`)
- **AvenCores** (Open AG Patcher) и **QNIX-Dev** ([eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher), MIT) — исходная открытая база (см. [`NOTICE`](NOTICE))

Распространяется под лицензией **GPL-3.0** ([`LICENSE`](LICENSE)).
