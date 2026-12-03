"""Скрипт запуска DePatch (используется лаунчерами и PyInstaller)."""

import sys

from patcher.__main__ import main


if __name__ == "__main__":
    raise SystemExit(main())
