# Руководство для контрибьюторов (Contributing to DePatch)

Спасибо за интерес к развитию **DePatch**! Этот документ описывает настройку окружения, стандарты кода и порядок внесения изменений.

## Быстрый старт для разработчиков

Требования: **Python 3.10+**, Git, и для GUI на Linux — системный пакет `python3-tk`.

```bash
git clone https://github.com/Ivan0967pro/DePatch.git
cd DePatch

# Создание виртуального окружения и установка в editable-режиме
python3 -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -e ".[dev]"
```

После установки доступны команды:

```bash
depatch --version
depatch --status --no-color
python3 -m patcher --help
```

## Запуск проверок и тестов

Перед отправкой Pull Request обязательно убедитесь, что все проверки проходят локально:

```bash
# 1. Проверка синтаксиса всех модулей
python3 -m compileall -q source

# 2. Юнит-тесты
python3 -m unittest discover -s tests -v

# 3. Smoke-проверка CLI
python3 source/main.py --version
python3 source/main.py --help
python3 source/main.py --status --no-color

# 4. Линтер (если установлен ruff)
ruff check source tests
```

На Windows также проверяйте PowerShell-скрипты без BOM:

```powershell
foreach ($f in @("scripts\quick_install_windows.ps1", "scripts\build_windows.ps1")) {
    $txt = [System.IO.File]::ReadAllText($f, [System.Text.Encoding]::UTF8)
    $null = [scriptblock]::Create($txt)
}
```

## Структура проекта

Подробное описание архитектуры находится в [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```text
├── source/
│   ├── main.py                  # Точка входа для лаунчеров и PyInstaller
│   ├── version.txt              # Метаданные версии Windows PE
│   └── patcher/
│       ├── __main__.py          # CLI/GUI диспетчер (`python -m patcher` / `depatch`)
│       ├── constants.py         # Имя приложения, версия, минимальные версии целей
│       ├── cli.py               # Консольный интерактивный режим
│       ├── core/
│       │   ├── engine.py        # Движок поиска, применения, отката и диагностики сети
│       │   └── guard.py         # Фоновый Update Guard (Windows / Linux / macOS)
│       ├── gui/
│       │   └── app.py           # Нативный десктопный GUI на Tkinter
│       ├── manager/             # Antigravity 2.0 (language_server)
│       ├── ide/                 # Antigravity IDE (main.js + кэш)
│       ├── agy/                 # Antigravity CLI (agy)
│       ├── vscode/              # Расширение VS Code + бинарь ~/.gemini/bin
│       └── utils/               # Атомарная запись, права, консоль, версии, обновления
├── scripts/                     # Скрипты сборки и установки в 1 клик
├── tests/                       # Юнит-тесты (unittest)
├── docs/                        # Архитектурная документация
└── pyproject.toml               # Конфигурация Python-пакета и инструментов
```

## Важные соглашения по коду

1. **Переводы строк и кодировка** (см. `.editorconfig` и `.gitattributes`):
   - Все `.sh`, `.command`, `.py`, `.md`, `.yml`, `.toml` файлы — строго **LF** (`\n`).
   - Все `.ps1` файлы — **UTF-8 без BOM** (наличие BOM ломает `irm ... | iex` в PowerShell 5.1 — это проверяется юнит-тестом).
2. **Синхронизация версий**:
   - При обновлении версии обновляйте её синхронно в:
     - `source/patcher/constants.py` (`VERSION`)
     - `source/version.txt` (`filevers`, `prodvers`, `FileVersion`, `ProductVersion`)
     - `pyproject.toml` (`version`)
     - `README.md`, `README.en.md` и `CHANGELOG.md`
3. **Приватность и чистота кода**:
   - Не добавляйте личные пути, имена пользователей ОС, токены или телеметрию в код и тесты.
   - Не добавляйте скомпилированные бинарники (`.exe`, `dist/`, `build/`) в git-коммиты.
4. **Добавление новых сигнатур**:
   - Новые сигнатуры для бинарных файлов оформляются как `Gate` внутри `MultiGate` с точным описанием заменяемых инструкций и обязательным юнит-тестом в `tests/test_patcher.py`.
   - Операции записи должны сохранять резервную копию до изменения и быть идемпотентными.

## Порядок работы с Pull Request

1. Сделайте fork репозитория и создайте ветку от `main` (`feat/...`, `fix/...`, `docs/...`).
2. Придерживайтесь понятных сообщений коммитов в стиле [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat: ...`, `fix: ...`, `docs: ...`, `ci: ...`, `refactor: ...`, `test: ...`.
3. Добавьте или обновите тесты в `tests/test_patcher.py`.
4. Откройте Pull Request и заполните чек-лист шаблона PR.

## Лицензия

Отправляя вклад в этот репозиторий, вы соглашаетесь, что ваши изменения распространяются на условиях лицензии **GPL-3.0** ([`LICENSE`](LICENSE)).
