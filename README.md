# DePatch (`v2.2.1`)

Нативное десктопное приложение на русском языке для снятия региональных ограничений в **Google Antigravity 2.0**, **Antigravity IDE**, **Antigravity CLI (`agy`)** и расширении **Gemini для VS Code** — без VPN, без смены региона аккаунта и без слёта после обновлений.

[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=flat-square&color=2f6feb&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=flat-square&color=34c77b&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-555?style=flat-square)](#установка-и-запуск)
[![License](https://img.shields.io/badge/License-GPL--3.0-555?style=flat-square)](./LICENSE)

---

## Установка и запуск

### Windows 10 / 11

Скачайте [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (или `DePatch_Windows_arm64.exe`) из раздела **Releases** и запустите двойным кликом — сразу откроется окно программы, Python не нужен.

Либо установите одной командой в PowerShell (сохранит `DePatch_Windows_*.exe` в папку **Загрузки**, создаст ярлык и сразу откроет окно; при повторном запуске команды сразу откроет уже скачанный файл без повторной загрузки, пока не выйдет новая версия):
```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```

### Ubuntu / Debian / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```

Скрипт сам определит `x64` или `ARM64`, установит файл в `~/.local/bin/depatch`, создаст ярлык **DePatch** в меню приложений и запустит окно программы.

### macOS (Intel и Apple Silicon)

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```

Скрипт скачает `DePatch_macOS`, снимет `quarantine` и создаст лаунчер `~/Applications/DePatch.command`.

---

## Как пользоваться

1. Запустите **DePatch** — откроется нативное окно со списком найденных продуктов (на первом месте **Antigravity 2.0**).
2. Нажмите **«Применить ко всем»** или кнопку **«Пропатчить»** напротив нужного компонента. Если файл занят запущенным процессом, DePatch сам закроет его при включённой галочке *«Закрывать процессы при блокировке файла»*.
3. **Update Guard включён по умолчанию** — при первом запуске он автоматически добавляется в автозапуск (Планировщик задач Windows без UAC / `systemd --user` на Linux / `LaunchAgent` на macOS) и защищает **только те компоненты, которые вы сами выбрали и пропатчили** (остальные приложения не трогает, а при нажатии «Откатить» снимает компонент с защиты).
4. Запустите Antigravity — готово.

---

## Возможности

- **Нативное окно приложения (без браузера)** — работает локально без открытия вкладок, портов и телеметрии. На Windows поддерживаются HiDPI, тёмный заголовок окна Windows 11, системный выбор файлов и запуск без лишней консоли.
- **Авто-защита от обновлений (`Update Guard`) по умолчанию** — лёгкий фоновый сторож проверяет `os.stat()` без лишней нагрузки на CPU и автоматически восстанавливает доступ (и `codesign` на macOS), если Google обновил приложение.
- **Поддержка всех компонентов Google Antigravity & Gemini:**
  1. **Antigravity 2.0** (`language_server` — x64 и ARM64, включая disp32-сигнатуры новых сборок Go)
  2. **Antigravity IDE** (`main.js` — `isGoogleInternal` + очистка `CachedData` и `Code Cache/js`)
  3. **Antigravity CLI (`agy`)** — x64 и ARM64 (`w1`, `w2`, `w4`)
  4. **Расширение VS Code** (`google.google-antigravity-*` + бинарь `~/.gemini/bin/antigravity`, включая Snap и Flatpak)
- **Обратимость и безопасность** — перед изменением создаётся резервная копия (`.agybak` / `.bak` / `.vscodebak`), на Linux/macOS применяется атомарная запись (`atomic_replace_posix`) и ad-hoc переподпись `codesign`. Откат выполняется одной кнопкой.
- **Консольный режим (`--cli`)** — автоматически используется на серверах без графической оболочки или при явном запуске с флагом `--cli`.

---

## Файлы в Releases

| Платформа | Автономный файл (без Python) | Архив с исходниками и лаунчером |
|---|---|---|
| **Windows x64** | `DePatch_Windows_x64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Windows ARM64** | `DePatch_Windows_arm64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Ubuntu / Linux x64** | `DePatch_Linux_x64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_ubuntu.sh`, `install_ubuntu.sh`) |
| **Ubuntu / Linux ARM64** | `DePatch_Linux_arm64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_linux.sh`) |
| **macOS (Intel + Apple Silicon)** | `DePatch_macOS` (`universal2`) | `DePatch_macOS.tar.gz` (`run_macos.command`) |
| **Контрольные суммы** | `SHA256SUMS.txt` | — |

---

## Запуск из исходников и параметры CLI

Работает на Python 3.10+ (для GUI на Linux нужен пакет `python3-tk`):

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch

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
depatch --guard             # запустить фоновый Update Guard
depatch --guard-once        # однократно проверить и восстановить доступ после обновлений
depatch --version           # показать версию
```

---

## Частые вопросы (FAQ)

- **Что происходит при обновлении Antigravity?**
  `Update Guard` включён по умолчанию и отслеживает изменение размера и времени модификации файлов (`os.stat()`). Как только обновление перезапишет `language_server` / `main.js` / `agy` / `extension.js`, DePatch автоматически обновит бэкап, восстановит доступ (и подпись `.app` на macOS).
- **Ошибка `HTTP 500` или `#3501 (You do not have a valid license)`?**
  Это серверная ошибка аккаунта на стороне Google API — локальная модификация на неё не влияет (попробуйте другой аккаунт Google).
- **Ошибка `HTTP 400 (User location is not supported)`?**
  Проверьте статус в DePatch; если всё отмечено как «Пропатчен», смените DNS ([Xbox DNS](https://xbox-dns.ru/), [dns.malw.link](https://info.dns.malw.link/), [GeoHide](https://dns.geohide.ru:8443/)) или VPN/аккаунт.
- **macOS пишет `Operation not permitted`?**
  Выдайте терминалу **Полный доступ к диску** (*Системные настройки → Конфиденциальность и безопасность → Полный доступ к диску*) и запустите `sudo ./DePatch_macOS`.

---

## Сборка и тесты

```bash
# Юнит-тесты:
python3 -m unittest discover -s tests -v

# Локальная сборка бинарника:
.\scripts\build_windows.ps1     # Windows
./scripts/build_linux.sh        # Ubuntu / Linux
./scripts/build_macos.sh        # macOS
```

---

## Участники (Contributors) и лицензия

- **Ivan0967pro** — автор и мейнтейнер **DePatch**
- **Google Antigravity / Gemini** — разработка, рефакторинг и тестирование (`Co-authored-by`)
- **AvenCores** (Open AG Patcher) и **QNIX-Dev** ([eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher), MIT) — исходная открытая база

Распространяется под лицензией **GPL-3.0** ([`LICENSE`](LICENSE)).
