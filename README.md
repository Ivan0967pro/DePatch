<div align="center">

# ⚡ DePatch (`v2.0.1`)

**Современный инструмент с веб-интерфейсом и авто-защитой от обновлений для Google Antigravity 2.0, Antigravity IDE, Antigravity CLI (`agy`) и Gemini в VS Code**

[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=for-the-badge&color=brightgreen&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=for-the-badge&color=blue&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Ubuntu%20%7C%20Linux%20%7C%20macOS-0ea5e9?style=for-the-badge)](#-быстрая-установка-в-1-клик)
[![Web UI](https://img.shields.io/badge/UI-Web%20UI%20%2B%20CLI-818cf8?style=for-the-badge)](#-что-умеет-depatch)
[![License](https://img.shields.io/badge/License-GPL--3.0-10b981?style=for-the-badge)](./LICENSE)

Снимает региональные ограничения в продуктах **Google Antigravity** и **Gemini** без VPN и без смены региона аккаунта — и **не слетает после обновлений** благодаря встроенному **Update Guard**.

</div>

---

## 🚀 Быстрая установка в 1 клик

Выберите свою операционную систему, скопируйте **одну команду** и вставьте в терминал — DePatch сам скачается, создаст ярлык и сразу откроет красивое **веб-меню** в браузере:

### 🪟 Windows 10 / 11 (PowerShell)
1. Нажмите `Win + X` → **Терминал** (или PowerShell).
2. Вставьте команду и нажмите `Enter`:
```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```
> Или просто скачайте [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (или `arm64.exe`) из раздела **Releases** и запустите двойным кликом — Python не нужен.

### 🐧 Ubuntu / Debian / Linux
1. Откройте терминал (`Ctrl + Alt + T`).
2. Вставьте команду и нажмите `Enter`:
```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```
> Скрипт сам определит `x64` или `ARM64`, установит бинарник в `~/.local/bin/depatch`, добавит ярлык **DePatch** в меню приложений Ubuntu и сразу запустит программу.

### 🍎 macOS (Intel и Apple Silicon M1–M4)
1. Откройте **Терминал** (`Cmd + Пробел` → `Terminal`).
2. Вставьте команду и нажмите `Enter`:
```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```
> Скрипт скачает универсальную сборку `DePatch_macOS`, автоматически снимет `quarantine` и создаст лаунчер `~/Applications/DePatch.command`.

---

## 📋 Пошаговая инструкция: как использовать (за 30 секунд)

1. **Закройте** Antigravity 2.0 / Antigravity IDE / VS Code (или оставьте включённой галочку *«Авто-закрытие процессов»* в веб-меню).
2. **Запустите DePatch** — автоматически откроется локальный веб-интерфейс (`http://127.0.0.1:...`).
3. На первом месте сверху находится главная карточка **★ #1 Antigravity 2.0** — нажмите **«⚡ Пропатчить Antigravity 2.0»** (или **«⚡ Пропатчить всё в 1 клик»**, если стоят ещё IDE / CLI / VS Code).
4. Нажмите **«Включить авто-защиту»** в блоке **🛡️ Update Guard** — после этого **любые будущие обновления Google Antigravity будут подхватываться автоматически без слёта патча**.
5. Запустите Antigravity — готово!

---

## ✨ Что умеет DePatch

- **🌐 Полноценное веб-меню (Web UI)** — современный тёмный интерфейс прямо в браузере (работает локально на `127.0.0.1`, без интернета и телеметрии, с живым журналом операций, выбором путей и откатом в 1 клик).
- **★ Antigravity 2.0 на первом месте** — автоматический поиск `language_server`, бинарный патч `hasValidAuth=true` с поддержкой `x86-64` и `ARM64`, включая устойчивые сигнатуры под новые сборки Go-компилятора.
- **🛡️ Авто-защита от обновлений (`Update Guard`)** — лёгкий фоновый сторож (Планировщик задач Windows без UAC / Ubuntu `systemd --user` / macOS `LaunchAgent`), который отслеживает файлы через `os.stat()` с нулевой нагрузкой и мгновенно восстанавливает патч и подпись, если Google обновил приложение.
- **💻 Полное покрытие экосистемы Google Antigravity & Gemini:**
  1. **Antigravity 2.0** (`language_server` — x64 и ARM64)
  2. **Antigravity IDE** (`main.js` — `isGoogleInternal` + автоочистка `CachedData` и `Code Cache/js`)
  3. **Antigravity CLI (`agy`)** — снятие экрана eligibility для x64 и всех ARM64-вариантов (`w1`, `w2`, `w4`)
  4. **Antigravity для VS Code** — расширение `google.google-antigravity-*` (`extension.js`) + бинарь `~/.gemini/bin/antigravity` (включая Snap и Flatpak на Ubuntu)
- **🔄 100% безопасно и обратимо** — перед любым изменением создаётся резервная копия (`.agybak` / `.bak` / `.vscodebak`), на Linux/macOS используется атомарная запись (`atomic_replace_posix`) и автоматическая ad-hoc переподпись `codesign`.
- **🖥️ Два режима работы** — Web UI по умолчанию + обновлённое консольное меню (`--cli`) для SSH и серверов без графики.

---

## 📦 Все файлы в Releases

На странице [**Releases**](https://github.com/Ivan0967pro/DePatch/releases/latest) для каждой версии автоматически собираются:

| Платформа | Автономный файл (без Python) | Архив с лаунчером (исходники) |
|---|---|---|
| **Windows x64** | `DePatch_Windows_x64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Windows ARM64** | `DePatch_Windows_arm64.exe` | `DePatch_Windows.zip` (`run_windows.bat`) |
| **Ubuntu / Debian / Linux x64** | `DePatch_Linux_x64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_ubuntu.sh` + `install_ubuntu.sh`) |
| **Ubuntu / Linux ARM64** | `DePatch_Linux_arm64` | `DePatch_Ubuntu_Linux.tar.gz` (`run_linux.sh`) |
| **macOS (Intel + Apple Silicon)** | `DePatch_macOS` (`universal2`) | `DePatch_macOS.tar.gz` (`run_macos.command`) |
| **Контрольные суммы** | `SHA256SUMS.txt` | — |

---

## 🛠️ Запуск из исходников и параметры CLI

Работает на Python 3.10+ **без обязательных внешних зависимостей** (есть встроенный парсер версий):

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

### Полезные флаги командной строки
```bash
depatch --web               # открыть веб-интерфейс (по умолчанию на десктопе)
depatch --cli               # открыть консольное меню в терминале
depatch --patch-all         # пропатчить все найденные компоненты без меню
depatch --status            # показать статус всех продуктов Antigravity и Update Guard
depatch --guard             # запустить фоновый сторож обновлений
depatch --guard-once        # однократно проверить и восстановить патч после обновлений
depatch --port 8765         # запустить Web UI на конкретном порту
depatch --version           # показать версию
```

---

## ❓ Частые вопросы (FAQ)

- **Что происходит, когда Antigravity обновляется?**
  Если включён **Update Guard** (кнопка в веб-меню или пункт `10` в CLI), фоновый сторож проверяет файлы каждые 15 секунд почти без нагрузки на CPU. Как только обновление заменяет `language_server` / `main.js` / `agy` / `extension.js`, DePatch автоматически обновляет бэкап, применяет патч (и переподписывает `.app` на macOS) — региональный доступ не слетает.
- **Ошибка `HTTP 500` или `#3501 (You do not have a valid license)`?**
  Это серверные ошибки аккаунта на стороне Google API — локальный патч на них не влияет (попробуйте другой аккаунт Google).
- **Ошибка `HTTP 400 (User location is not supported)`?**
  Проверьте статус патча в DePatch; если всё пропатчено, смените DNS ([Xbox DNS](https://xbox-dns.ru/), [dns.malw.link](https://info.dns.malw.link/), [GeoHide](https://dns.geohide.ru:8443/)) или VPN/аккаунт.
- **macOS пишет `Operation not permitted`?**
  Разрешите терминалу **Полный доступ к диску** (*Системные настройки → Конфиденциальность и безопасность → Полный доступ к диску*) и запустите через `sudo ./DePatch_macOS`.

---

## 🧪 Сборка и тесты

```bash
# Юнит-тесты (Windows / Ubuntu / macOS):
python3 -m unittest discover -s tests -v

# Локальная сборка бинарника:
.\scripts\build_windows.ps1     # Windows
./scripts/build_linux.sh        # Ubuntu / Linux
./scripts/build_macos.sh        # macOS
```

---

## 📜 Лицензия и атрибуция

Распространяется под лицензией **GPL-3.0** ([`LICENSE`](LICENSE)).
Основано на открытых наработках **Open AG Patcher** (AvenCores) и [eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher) (MIT).
