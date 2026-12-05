"""Скрипт запуска DePatch (используется лаунчерами и PyInstaller)."""

import os
import sys

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from patcher.__main__ import main


if __name__ == "__main__":
    raise SystemExit(main())
