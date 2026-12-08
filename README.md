# DePatch (`v1.5.0`)

**Русский** | [English](README.en.md)

Снимает клиентскую проверку региона и экран *«Sorry, this account is ineligible»* в **Google Antigravity** (2.0, IDE, CLI и VS Code) — в один клик и без слёта после обновлений.

> **Важно про VPN / DNS:** DePatch убирает **локальную проверку аккаунта/региона** в самом приложении (которая блокирует вход даже с включённым VPN). Для самих запросов моделей к серверам Google API из неподдерживаемых стран по-прежнему нужен **VPN или рабочий DNS-прокси** — иначе сервер Google вернёт `HTTP 400: User location is not supported for the API use`.

[![CI](https://img.shields.io/github/actions/workflow/status/Ivan0967pro/DePatch/build-python.yml?branch=main&style=flat-square&label=CI)](https://github.com/Ivan0967pro/DePatch/actions/workflows/build-python.yml)
[![Release](https://img.shields.io/github/v/release/Ivan0967pro/DePatch?style=flat-square&color=2f6feb&label=Release)](https://github.com/Ivan0967pro/DePatch/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Ivan0967pro/DePatch/total?style=flat-square&color=34c77b&label=Downloads)](https://github.com/Ivan0967pro/DePatch/releases)
[![OS](https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-555?style=flat-square)](#установка)
[![License](https://img.shields.io/badge/License-GPL--3.0-555?style=flat-square)](./LICENSE)

---

## Установка

### Windows 10 / 11

Скачайте [`DePatch_Windows_x64.exe`](https://github.com/Ivan0967pro/DePatch/releases/latest) (или `arm64.exe`) и откройте двойным кликом — Python не нужен.

Или запустите в PowerShell (установит в `%LOCALAPPDATA%\DePatch` с проверкой SHA-256, создаст ярлык на Рабочем столе и в меню «Пуск» и сразу откроет):
```powershell
irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
```

### Ubuntu / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_linux.sh | bash
```

### macOS (Intel / Apple Silicon)

```bash
curl -fsSL https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_macos.sh | bash
```

---

## Как пользоваться

1. Откройте **DePatch**.
2. Нажмите **«Применить ко всем»** (или кнопку напротив нужного приложения).
3. Запустите **Antigravity** — готово.

---

## Что умеет

- **Все продукты Google Antigravity:** Antigravity 2.0 (`hasValidAuth` + `onboardUser bypass` на x64 и Apple Silicon ARM64), Antigravity IDE (включая встроенное расширение `extensions/agy`, `--hub` и InnoSetup `_/` в v2.8+/v2.9+), CLI (`agy`) и расширение VS Code / удалённые серверы `~/.antigravity-ide-server` (x64, ARM64 и macOS `universal2`, включая Rudex).
- **SSH / WSL Remote без VPN на VPS (обратный SSH-туннель):** при подключении к удалённому серверу IDE сама поднимает обратный SSH-туннель обратно на ваш ПК, автоматически патчит серверный бинарь `agy` и пускает через ваш VPN **только запросы к Google AI API**. На сам VPS никакой VPN ставить не нужно — остальной трафик сервера идёт как обычно.
- **Не слетает после обновлений и работает в фоне (`Update Guard`):** проверяет защищённые компоненты каждые 3 секунды, восстанавливает занятый `language_server.exe` через горячую замену на Windows без закрытия окна и ведёт умные логи 24/7 даже при закрытом окне DePatch.
- **Безопасное исправление DNS / `hosts` в 1 клик:** автоматически выявляет `no such host` / сломанный прокси-DNS, чистит конфликтующие записи с бэкапом, автооткатом и кнопкой **«Вернуть мой DNS»**.
- **Автообновление DePatch в 1 клик:** при выходе новой версии достаточно нажать **«Обновить»** прямо в окне — файлы скачаются с GitHub (с проверкой SHA-256), обновятся копии и ярлыки/иконка и приложение перезапустится само.
- **Автозапуск и изолированный перезапуск Antigravity IDE:** сразу открывает обработанный клиент, а для **Antigravity IDE** аккуратно перезапускает только `Antigravity IDE` перед очисткой V8-кэша (`CachedData`), не затрагивая открытый **Antigravity 2.0** (отключается чекбоксом в окне).
- **Безопасно, обратимо и полностью удаляемо:** перед изменением создаётся резервная копия (откат — в 1 клик), а кнопка **«Удалить DePatch»** внизу окна (или флаг `--uninstall`) позволяет с подтверждением полностью удалить приложение, Update Guard, ярлыки и `~/.depatch`.
- **Простое окно программы:** без браузера, без открытых портов и без телеметрии. Есть консольный режим (`--cli`).
- **Умные логи и диагностика (включены по умолчанию):** отслеживают запуск, вход, чат (включая `~/Library/Logs/Antigravity/` на macOS), моменты обновлений Antigravity (`[AutoUpdater]` и смену версий) и ошибки, проверяют DNS, TCP:443 и реальный TLS handshake (ловит DPI/SNI таймауты), копируют или сохраняют чистый отчёт (без токенов, почты и личных путей). При желании отключаются кнопкой **«Выкл. логи»**.

---

## Частые вопросы

- **Обновился Antigravity и доступ пропал?** `Update Guard` сам всё вернёт в течение 3 секунд (включая горячую замену без закрытия окна; либо нажмите «Проверить» в окне).
- **Ошибка `HTTP 400 (User location is not supported)`?** Нажмите «Проверить сеть» внизу окна — если компонент уже обработан, смените DNS ([Xbox DNS](https://xbox-dns.ru/), [dns.malw.link](https://info.dns.malw.link/), [GeoHide](https://dns.geohide.ru:8443/)) или VPN/аккаунт.
- **Ошибка `HTTP 500` или `#3501 (You do not have a valid license)`?** Это ограничение конкретного Google-аккаунта на стороне сервера — попробуйте другой аккаунт.
- **Нужно ли ставить VPN или DePatch на VPS при работе по SSH Remote?** Нет — после обработки Antigravity IDE на вашем ПК она при подключении сама поднимает обратный SSH-туннель обратно на ваш ПК, автоматически патчит серверный бинарь `agy` и пускает через ваш VPN только запросы к Google AI API. На сам VPS никакой VPN ставить не нужно, остальной трафик сервера идёт как обычно.
- **macOS пишет `Operation not permitted`?** Выдайте терминалу *Полный доступ к диску* и запустите `sudo ./DePatch_macOS`.

---

## CLI и запуск из исходников

Требуется Python 3.10+ (на Linux для GUI нужен `python3-tk`):

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch
pip install .
```

Основные флаги:

```bash
depatch --gui           # окно приложения (по умолчанию)
depatch --cli           # консольное меню
depatch --patch-all     # применить ко всем найденным без меню
depatch --status        # показать статус компонентов и Update Guard
depatch --diagnose      # собрать и скопировать диагностический отчёт
depatch --fix-dns       # безопасно починить сбой DNS / hosts (с бэкапом)
depatch --restore-dns   # вернуть прежние настройки DNS / hosts
depatch --watch-launch  # отслеживать запуск и вход Antigravity
depatch --clear-logs    # очистить журнал DePatch
depatch --cleanup       # удалить следы прошлых патчеров, конфликты автозапуска и временные файлы
depatch --guard         # запустить фоновый Update Guard (или --guard-once для разовой проверки)
depatch --uninstall     # полностью удалить DePatch с подтверждением
depatch --version       # показать версию (также --no-color, --skip-update-check, --help)
```

Локальная сборка и тесты:

```bash
python3 -m unittest discover -s tests -v
.\scripts\build_windows.ps1   # Windows
./scripts/build_linux.sh      # Linux
./scripts/build_macos.sh      # macOS
```

---

## Разработчикам и лицензия

- [Архитектура](docs/ARCHITECTURE.md) · [Контрибьюторам](CONTRIBUTING.md) · [Безопасность](SECURITY.md) · [История изменений](CHANGELOG.md) · [Кодекс поведения](CODE_OF_CONDUCT.md) · [Сторонние лицензии](NOTICE)
- **Автор:** Ivan0967pro · **Исходная открытая база:** AvenCores (Open AG Patcher) и QNIX-Dev ([eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher), MIT)
- **Лицензия:** [GPL-3.0](LICENSE)
