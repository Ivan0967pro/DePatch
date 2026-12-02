import re

try:
    from packaging.version import Version as _PackagingVersion
except ImportError:
    _PackagingVersion = None


def normalize_version_str(ver_str):
    """Normalizes OS package versions (e.g. Debian '1:2.5.5-1ubuntu1' or '2.5.5-1731523200')
    into a PEP 440-compatible numeric prefix."""
    if not ver_str:
        return ""
    s = str(ver_str).strip().lstrip("vV")
    if ":" in s:
        s = s.split(":", 1)[1]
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

    def _key(self, other):
        a = self._parts
        b = other._parts
        n = max(len(a), len(b))
        return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))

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
