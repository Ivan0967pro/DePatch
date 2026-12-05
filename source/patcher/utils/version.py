import json
import os
import re
import struct

try:
    from packaging.version import Version as _PackagingVersion
except ImportError:
    _PackagingVersion = None

MAX_ASAR_HEADER_BYTES = 16 * 1024 * 1024
MAX_PACKAGE_JSON_BYTES = 4 * 1024 * 1024


def normalize_version_str(ver_str):
    """Normalizes OS package versions (e.g. Debian '1:2.5.5-1ubuntu1' or '2.5.5-1731523200')
    into a PEP 440-compatible numeric prefix."""
    if not ver_str:
        return ""
    s = str(ver_str).strip().lstrip("vV")
    if ":" in s:
        s = s.split(":", 1)[1].strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)", s)
    return m.group(1) if m else s


class _SimpleVersion:
    """Zero-dependency fallback when packaging.version is not installed."""

    def __init__(self, ver_str):
        norm = normalize_version_str(ver_str)
        if not norm or not re.match(r"^\d+(?:\.\d+)*$", norm):
            raise ValueError(f"Invalid version: {ver_str!r}")
        self._parts = tuple(int(p) for p in norm.split("."))
        self._raw = norm

    def _canonical_parts(self):
        parts = list(self._parts)
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        return tuple(parts)

    def _key(self, other):
        a = self._parts
        b = other._parts
        n = max(len(a), len(b))
        return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))

    def __hash__(self):
        return hash(self._canonical_parts())

    def __eq__(self, other):
        if not isinstance(other, _SimpleVersion):
            return NotImplemented
        a, b = self._key(other)
        return a == b

    def __lt__(self, other):
        if not isinstance(other, _SimpleVersion):
            return NotImplemented
        a, b = self._key(other)
        return a < b

    def __le__(self, other):
        if not isinstance(other, _SimpleVersion):
            return NotImplemented
        a, b = self._key(other)
        return a <= b

    def __gt__(self, other):
        if not isinstance(other, _SimpleVersion):
            return NotImplemented
        a, b = self._key(other)
        return a > b

    def __ge__(self, other):
        if not isinstance(other, _SimpleVersion):
            return NotImplemented
        a, b = self._key(other)
        return a >= b

    def __str__(self):
        return self._raw

    def __repr__(self):
        return f"Version({self._raw!r})"


def parse_version(ver_str):
    """Parses a version string using packaging.version.Version if installed, else built-in fallback."""
    norm = normalize_version_str(ver_str)
    if not norm:
        raise ValueError(f"Empty version: {ver_str!r}")
    if _PackagingVersion is not None:
        return _PackagingVersion(norm)
    return _SimpleVersion(norm)


def read_version_from_package_json(pkg_path):
    """Безопасно читает строковую версию из распакованного package.json (с защитой от огромных/битых файлов)."""
    if not pkg_path or not os.path.isfile(pkg_path):
        return None
    try:
        sz = os.path.getsize(pkg_path)
        if sz <= 0 or sz > MAX_PACKAGE_JSON_BYTES:
            return None
        with open(pkg_path, "rb") as f:
            raw = f.read(MAX_PACKAGE_JSON_BYTES + 1)
        if len(raw) > MAX_PACKAGE_JSON_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        ver = data.get("version")
        if isinstance(ver, (str, int, float)) and not isinstance(ver, bool):
            ver_s = str(ver).strip()
            return ver_s if ver_s else None
    except Exception:
        pass
    return None


def read_asar_header(f, file_size=None):
    """Безопасно разбирает заголовок Electron ASAR (Chromium Pickle) с защитой от переполнения памяти и обрезки."""
    try:
        if file_size is None:
            try:
                file_size = os.fstat(f.fileno()).st_size
            except Exception:
                f.seek(0, os.SEEK_END)
                file_size = f.tell()

        if file_size is not None and file_size < 16:
            return None, None

        f.seek(0)
        prefix = f.read(16)
        if len(prefix) != 16:
            return None, None

        _pickle_sz, header_size, _str_pickle_sz, json_size = struct.unpack("<IIII", prefix)
        if json_size == 0 or json_size > MAX_ASAR_HEADER_BYTES:
            return None, None
        if header_size < json_size or header_size > MAX_ASAR_HEADER_BYTES + 4096:
            return None, None

        payload_offset = 8 + header_size
        if payload_offset < 16 + json_size:
            return None, None
        if file_size is not None and payload_offset > file_size:
            return None, None

        json_bytes = f.read(json_size)
        if len(json_bytes) != json_size:
            return None, None

        header = json.loads(json_bytes.decode("utf-8"))
        if not isinstance(header, dict):
            return None, None
        return header, payload_offset
    except Exception:
        return None, None


def read_package_json_from_asar(asar_path):
    """Безопасно извлекает version из app.asar (включая app.asar.unpacked/package.json при unpacked: true)."""
    if not asar_path or not os.path.isfile(asar_path):
        return None
    try:
        fsize = os.path.getsize(asar_path)
        if fsize < 16:
            return None
        with open(asar_path, "rb") as f:
            header, payload_offset = read_asar_header(f, file_size=fsize)
            if header is None or payload_offset is None:
                return None

            files = header.get("files")
            if not isinstance(files, dict):
                return None
            pkg_entry = files.get("package.json")
            if not isinstance(pkg_entry, dict):
                return None

            if pkg_entry.get("unpacked"):
                unpacked_pkg = os.path.join(f"{asar_path}.unpacked", "package.json")
                return read_version_from_package_json(unpacked_pkg)

            if "offset" not in pkg_entry or "size" not in pkg_entry:
                return None

            offset = int(pkg_entry["offset"])
            size = int(pkg_entry["size"])
            if offset < 0 or size <= 0 or size > MAX_PACKAGE_JSON_BYTES:
                return None
            abs_pos = payload_offset + offset
            if abs_pos + size > fsize:
                return None

            f.seek(abs_pos)
            data = f.read(size)
            if len(data) != size:
                return None

            pkg_data = json.loads(data.decode("utf-8"))
            if not isinstance(pkg_data, dict):
                return None
            ver = pkg_data.get("version")
            if isinstance(ver, (str, int, float)) and not isinstance(ver, bool):
                ver_s = str(ver).strip()
                return ver_s if ver_s else None
    except Exception:
        pass
    return None
