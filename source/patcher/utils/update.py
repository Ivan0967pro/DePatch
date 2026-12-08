import os
import re
import sys
import json
import time
import shutil
import hashlib
import zipfile
import platform
import tempfile
import subprocess
import urllib.request
import urllib.error
import webbrowser

from patcher.constants import VERSION, COLOR_CYAN, COLOR_GREEN, COLOR_YELLOW, COLOR_BOLD, COLOR_UNDERLINE
from patcher.utils.admin import clean_pyinstaller_env, get_real_user_home
from patcher.utils.console import color, link, safe_print, info, ok, warn, hint, _frame_border, _frame_row
from patcher.utils.version import parse_version as _pkg_parse_version

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+))?$")


GITHUB_REPO = os.environ.get("DEPATCH_REPO") or os.environ.get("OPEN_AG_PATCHER_REPO") or "Ivan0967pro/DePatch"
GITHUB_REPO = GITHUB_REPO.strip()
REPO_URL = f"https://github.com/{GITHUB_REPO}"
RELEASES_URL = f"{REPO_URL}/releases"
ISSUES_URL = f"{REPO_URL}/issues"
API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GOIDA_VPN_URL = "https://github.com/AvenCores/goida-vpn-configs"

LAST_UPDATE_RESULT = None
LAST_RELEASE_INFO = None


def get_last_update_result():
    return LAST_UPDATE_RESULT


def set_last_update_result(result):
    global LAST_UPDATE_RESULT
    LAST_UPDATE_RESULT = result


def get_last_release_info():
    return LAST_RELEASE_INFO


def set_last_release_info(info_dict):
    global LAST_RELEASE_INFO
    LAST_RELEASE_INFO = info_dict


def print_network_error_warning():
    """Печатает предупреждение об ошибке сети и совет по VPN при ручной проверке обновлений."""
    warn("Не удалось проверить обновления (ошибка сети).")
    vpn_link = link(GOIDA_VPN_URL, "goida-vpn-configs", COLOR_CYAN, COLOR_UNDERLINE)
    hint("Рекомендация: включите VPN для подключения к GitHub и проверки новых версий.")
    hint(f"Бесплатные VPN-конфиги: {vpn_link} (автообновляемые V2Ray/VLESS/Hysteria от AvenCores)")


def print_network_error_banner():
    """Печатает заметную рамку в главном меню при сетевой ошибке проверки обновлений."""
    vpn_link = link(GOIDA_VPN_URL, "goida-vpn-configs", COLOR_CYAN, COLOR_UNDERLINE)
    safe_print(f"  {_frame_border('╔', '═', '╗', COLOR_YELLOW)}")
    safe_print(f"  {_frame_row(color('ВНИМАНИЕ: ошибка проверки обновлений', COLOR_YELLOW, COLOR_BOLD), accent=COLOR_YELLOW)}")
    safe_print(f"  {_frame_row(color('Включите VPN для доступа к GitHub', COLOR_CYAN, COLOR_BOLD), accent=COLOR_YELLOW)}")
    safe_print(f"  {_frame_row(color(f'Бесплатный VPN: {vpn_link}', COLOR_CYAN), accent=COLOR_YELLOW)}")
    safe_print(f"  {_frame_border('╚', '═', '╝', COLOR_YELLOW)}")
    safe_print()


def print_update_status_notice():
    """Печатает статус обновлений или предупреждение о сетевой ошибке в главном меню."""
    if LAST_UPDATE_RESULT == "network_error":
        print_network_error_banner()
    elif isinstance(LAST_UPDATE_RESULT, tuple) and LAST_UPDATE_RESULT[0] == "update_available":
        _, tag, url = LAST_UPDATE_RESULT
        info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
        hint(f"Скачать: {color(url, COLOR_CYAN)}")
        safe_print()
    elif LAST_UPDATE_RESULT == "up_to_date":
        ok(f"Установлена актуальная версия DePatch (v{VERSION})")
        safe_print()


def _is_safe_https_url(url):
    return isinstance(url, str) and url.strip().lower().startswith("https://")


def _extract_api_sha256(asset_dict):
    raw_digest = str((asset_dict or {}).get("digest") or "").strip().lower()
    if raw_digest.startswith("sha256:"):
        cand = raw_digest.split(":", 1)[1].strip()
        if _SHA256_HEX_RE.match(cand):
            return cand
    return ""


def _parse_version(v):
    """Parse a version string like '2.0.1' into a tuple of ints."""
    v = v.strip().lstrip("vV")
    parts = []
    for p in v.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            break
    return tuple(parts)


def _is_newer_version(latest_tag, current_ver=VERSION):
    """Сравнивает версии через packaging.version с фоллбэком на _parse_version."""
    lat_s = (latest_tag or "").strip().lstrip("vV")
    cur_s = (current_ver or "").strip().lstrip("vV")
    try:
        return _pkg_parse_version(lat_s) > _pkg_parse_version(cur_s)
    except Exception:
        return _parse_version(lat_s) > _parse_version(cur_s)


def _fetch_latest_release_via_redirect(timeout=5):
    """Запасной канал получения последнего релиза без GitHub API rate-limit (через 302 редирект /releases/latest)."""
    url = f"{RELEASES_URL}/latest"
    req = urllib.request.Request(url, headers={"User-Agent": f"DePatch/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl() or ""
        marker = "/releases/tag/"
        if marker not in final_url:
            return None
        tag = final_url.split(marker, 1)[1].split("?", 1)[0].split("#", 1)[0].strip("/")
        if not tag:
            return None
        expected = get_expected_asset_name()
        dl_base = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}"
        return {
            "tag": tag,
            "html_url": f"{RELEASES_URL}/tag/{tag}",
            "from_redirect": True,
            "assets": [
                {"name": expected, "url": f"{dl_base}/{expected}", "size": 0},
                {"name": "SHA256SUMS.txt", "url": f"{dl_base}/SHA256SUMS.txt", "size": 0},
            ],
            "zipball_url": f"https://github.com/{GITHUB_REPO}/archive/refs/tags/{tag}.zip",
        }
    except Exception:
        return None


def _fetch_latest_release_info(timeout=5):
    """Fetch latest release metadata from GitHub API with rate-limit fallback via HTML redirect."""
    req = urllib.request.Request(API_URL, headers={
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"DePatch/{VERSION}",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            tag = (data.get("tag_name") or "").strip()
            if not tag:
                return _fetch_latest_release_via_redirect(timeout=timeout)
            html_url = (data.get("html_url") or "").strip() or RELEASES_URL
            assets = []
            for a in data.get("assets") or []:
                if isinstance(a, dict) and a.get("name") and a.get("browser_download_url"):
                    entry = {
                        "name": a["name"],
                        "url": a["browser_download_url"],
                        "size": int(a.get("size") or 0),
                    }
                    api_sha = _extract_api_sha256(a)
                    if api_sha:
                        entry["sha256"] = api_sha
                    assets.append(entry)
            return {
                "tag": tag,
                "html_url": html_url,
                "from_redirect": False,
                "assets": assets,
                "zipball_url": f"https://github.com/{GITHUB_REPO}/archive/refs/tags/{tag}.zip",
            }
    except Exception:
        return _fetch_latest_release_via_redirect(timeout=timeout)


def _fetch_latest_release(timeout=5):
    """Fetch latest release info from GitHub API. Returns (tag, html_url) or (None, None)."""
    rel = _fetch_latest_release_info(timeout=timeout)
    if not rel:
        return None, None
    return rel["tag"], rel["html_url"]


def check_for_updates(silent=True, timeout=5):
    """Проверяет наличие новой версии DePatch. Возвращает True, если доступно обновление."""
    global LAST_UPDATE_RESULT, LAST_RELEASE_INFO
    rel = _fetch_latest_release_info(timeout=timeout)

    if rel is None:
        LAST_UPDATE_RESULT = "network_error"
        if not silent:
            print_network_error_warning()
        return False

    LAST_RELEASE_INFO = rel
    tag = rel["tag"]
    url = rel["html_url"]

    if _is_newer_version(tag, VERSION):
        LAST_UPDATE_RESULT = ("update_available", tag, url)
        if not silent:
            info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
            hint(f"Скачать: {color(url, COLOR_CYAN)}")
        return True

    LAST_UPDATE_RESULT = "up_to_date"
    if not silent:
        ok(f"Уже установлена актуальная версия DePatch (v{VERSION})")
    return False


def _normalize_platform_arch(sys_platform=None, machine=None):
    plat = (sys_platform or sys.platform).lower()
    arch_raw = (machine or platform.machine() or "").strip().lower()
    if plat.startswith("win") and not machine:
        arch_raw = (
            os.environ.get("PROCESSOR_ARCHITEW6432")
            or os.environ.get("PROCESSOR_ARCHITECTURE")
            or arch_raw
        ).strip().lower()
    arch = "arm64" if arch_raw in ("arm64", "aarch64", "armv8l", "armv8b") else "x64"
    return plat, arch


def get_expected_asset_name(sys_platform=None, machine=None):
    """Возвращает имя бинарного ассета GitHub Release для текущей ОС и архитектуры."""
    plat, arch = _normalize_platform_arch(sys_platform=sys_platform, machine=machine)
    if plat.startswith("win"):
        return f"DePatch_Windows_{arch}.exe"
    if plat == "darwin":
        return "DePatch_macOS"
    return f"DePatch_Linux_{arch}"


def _candidate_asset_names(sys_platform=None, machine=None, tag=None):
    plat, arch = _normalize_platform_arch(sys_platform=sys_platform, machine=machine)
    if plat.startswith("win"):
        base = [f"DePatch_Windows_{arch}.exe"]
    elif plat == "darwin":
        alt_arch = "arm64" if arch == "arm64" else "x64"
        base = [
            "DePatch_macOS",
            "DePatch_macOS_universal2",
            f"DePatch_macOS_{alt_arch}",
        ]
        if alt_arch == "x64":
            base.append("DePatch_macOS_amd64")
    else:
        alt = "aarch64" if arch == "arm64" else "amd64"
        base = [f"DePatch_Linux_{arch}", f"DePatch_Linux_{alt}"]

    tag_s = (tag or "").strip()
    if not tag_s:
        return base
    ver_bare = tag_s.lstrip("vV")
    prefixes = []
    for pref in (tag_s, f"v{ver_bare}" if ver_bare else "", ver_bare):
        if pref and pref not in prefixes:
            prefixes.append(pref)
    versioned = []
    for name in base:
        suffix = name[len("DePatch_"):] if name.startswith("DePatch_") else name
        for pref in prefixes:
            cand = f"DePatch_{pref}_{suffix}"
            if cand not in versioned:
                versioned.append(cand)
    return versioned + base


def select_release_asset(release_info, expected_name=None, sys_platform=None, machine=None):
    """Подбирает URL бинарника для текущей платформы и URL SHA256SUMS.txt из метаданных релиза."""
    if not isinstance(release_info, dict):
        return None, None
    tag = (release_info.get("tag") or "").strip()
    if expected_name:
        candidates = [expected_name]
        if tag and expected_name.startswith("DePatch_") and f"_{tag}_" not in expected_name:
            suffix = expected_name[len("DePatch_"):]
            candidates = [f"DePatch_{tag}_{suffix}", expected_name]
        redirect_target = expected_name
    else:
        candidates = _candidate_asset_names(sys_platform=sys_platform, machine=machine, tag=tag)
        redirect_target = get_expected_asset_name(sys_platform=sys_platform, machine=machine)
    assets = release_info.get("assets") or []

    by_lower = {}
    sums_url = None
    for a in assets:
        if not isinstance(a, dict):
            continue
        name = a.get("name", "")
        if not name:
            continue
        low = name.lower()
        if low == "sha256sums.txt":
            sums_url = a.get("url")
        by_lower[low] = a

    matched = None
    for cand in candidates:
        if not cand:
            continue
        found = by_lower.get(cand.lower())
        if found is not None:
            matched = found
            break

    if matched is not None and not sums_url:
        per_asset_sha = by_lower.get(f"{matched.get('name', '').lower()}.sha256")
        if per_asset_sha is not None:
            sums_url = per_asset_sha.get("url")

    if matched is None and tag and (not assets or release_info.get("from_redirect")):
        matched = {
            "name": redirect_target,
            "url": f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/{redirect_target}",
            "size": 0,
        }
    return matched, sums_url


def _parse_sha256sums(text, asset_name):
    """Ищет контрольную сумму SHA-256 для конкретного файла в SHA256SUMS.txt или <asset>.sha256."""
    want = (asset_name or "").strip().lower()
    if not want:
        return None
    non_empty = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    for line in non_empty:
        m = _SHA256_LINE_RE.match(line)
        if not m:
            continue
        digest = m.group(1).lower()
        raw_fname = (m.group(2) or "").strip()
        if not raw_fname:
            if len(non_empty) == 1:
                return digest
            continue
        norm_fname = raw_fname.lstrip("*").strip().replace("\\", "/")
        base_fname = os.path.basename(norm_fname).lower()
        if norm_fname.lower() == want or base_fname == want:
            return digest
    return None


def _fetch_expected_sha256(sums_url, asset_name, timeout=10):
    if not sums_url or not _is_safe_https_url(sums_url):
        return None
    req = urllib.request.Request(sums_url, headers={"User-Agent": f"DePatch/{VERSION}"})
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                if isinstance(final_url, str) and final_url and not _is_safe_https_url(final_url):
                    return None
                txt = resp.read().decode("utf-8", errors="replace")
            return _parse_sha256sums(txt, asset_name)
        except Exception:
            if attempt == 0:
                time.sleep(0.4)
    return None


def _download_file(url, dest_path, on_progress=None, timeout=60, retries=2):
    """Скачивает файл по HTTPS (с ретраями и буфером 256 КБ), вычисляет SHA-256 и отдаёт прогресс."""
    if not _is_safe_https_url(url):
        raise ValueError(f"Небезопасный URL обновления (требуется HTTPS): {url}")
    req = urllib.request.Request(url, headers={
        "User-Agent": f"DePatch/{VERSION}",
        "Accept": "application/octet-stream",
    })
    last_err = None
    for attempt in range(max(1, int(retries))):
        h = hashlib.sha256()
        downloaded = 0
        last_cb = 0.0
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final_url = getattr(resp, "geturl", lambda: "")()
                if isinstance(final_url, str) and final_url and not _is_safe_https_url(final_url):
                    raise ValueError(f"Небезопасный редирект при скачивании: {final_url}")
                total_hdr = resp.headers.get("Content-Length")
                total = int(total_hdr) if (total_hdr and total_hdr.isdigit()) else 0
                with open(dest_path, "wb") as f:
                    while True:
                        chunk = resp.read(262144)
                        if not chunk:
                            break
                        f.write(chunk)
                        h.update(chunk)
                        downloaded += len(chunk)
                        now = time.monotonic()
                        if on_progress and (now - last_cb >= 0.08 or (total and downloaded >= total)):
                            last_cb = now
                            try:
                                on_progress(downloaded, total)
                            except Exception:
                                pass
                    f.flush()
                    os.fsync(f.fileno())
            if total and downloaded < total:
                raise IOError(f"неполная загрузка ({downloaded} из {total} байт)")
            if on_progress:
                try:
                    on_progress(downloaded, total or downloaded)
                except Exception:
                    pass
            return downloaded, h.hexdigest().lower()
        except Exception as e:
            last_err = e
            if attempt + 1 < max(1, int(retries)):
                time.sleep(0.6 * (attempt + 1))
                continue
            raise last_err


def _write_installed_release_tag(tag):
    """Синхронизирует ~/.depatch/installed_release.txt с установленным релизом."""
    if not tag:
        return
    try:
        from patcher.core.engine import get_state_dir
        from patcher.utils.file import fix_posix_permissions
        tag_file = os.path.join(get_state_dir(), "installed_release.txt")
        with open(tag_file, "w", encoding="utf-8", newline="") as f:
            f.write(tag.strip())
        fix_posix_permissions(tag_file)
    except Exception:
        pass


def read_windows_exe_version(path):
    """Читает FileVersion (major, minor, patch, build) из PE-ресурса .exe через Win32 version.dll (<0.1 мс)."""
    if os.name != "nt" or not path or not os.path.isfile(path):
        return (0, 0, 0, 0)
    try:
        import ctypes

        class _VS_FIXEDFILEINFO(ctypes.Structure):
            _fields_ = [
                ("dwSignature", ctypes.c_uint32),
                ("dwStrucVersion", ctypes.c_uint32),
                ("dwFileVersionMS", ctypes.c_uint32),
                ("dwFileVersionLS", ctypes.c_uint32),
            ]

        ver = ctypes.windll.version
        ver.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        ver.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
        ver.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        ver.GetFileVersionInfoW.restype = ctypes.c_int
        ver.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        ver.VerQueryValueW.restype = ctypes.c_int

        dummy = ctypes.c_uint32(0)
        size = ver.GetFileVersionInfoSizeW(path, ctypes.byref(dummy))
        if not size:
            return (0, 0, 0, 0)
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return (0, 0, 0, 0)
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint32(0)
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)):
            return (0, 0, 0, 0)
        if not ptr.value or length.value < ctypes.sizeof(_VS_FIXEDFILEINFO):
            return (0, 0, 0, 0)
        ffi = _VS_FIXEDFILEINFO.from_address(ptr.value)
        if ffi.dwSignature != 0xFEEF04BD:
            return (0, 0, 0, 0)
        return (
            (ffi.dwFileVersionMS >> 16) & 0xFFFF,
            ffi.dwFileVersionMS & 0xFFFF,
            (ffi.dwFileVersionLS >> 16) & 0xFFFF,
            ffi.dwFileVersionLS & 0xFFFF,
        )
    except Exception:
        return (0, 0, 0, 0)


def _replace_windows_file_locksafe(src_path, dst_path):
    """Атомарно заменяет .exe на Windows даже если dst_path сейчас запущен в фоне (--guard).

    Использует NTFS FILE_SHARE_DELETE: переименовывает занятый файл в `.sync_old.*`,
    ставит на его место новый бинарник и пытается сразу удалить старый хвост.
    """
    dst_abs = os.path.abspath(dst_path)
    src_abs = os.path.abspath(src_path)
    if os.path.normcase(src_abs) == os.path.normcase(dst_abs):
        return False

    stamp = f"{os.getpid()}_{int(time.time() * 1000) % 100000}"
    tmp_new = f"{dst_abs}.sync_new.{stamp}"
    temp_old = os.path.join(tempfile.gettempdir(), f"DePatch_sync_old_{stamp}.exe")
    same_dir_old = f"{dst_abs}.sync_old.{stamp}"

    try:
        shutil.copy2(src_abs, tmp_new)
        try:
            os.replace(tmp_new, dst_abs)
            return True
        except OSError:
            if not os.path.exists(dst_abs):
                raise
            # Переносим занятый .exe в %TEMP% (на том же NTFS-томе), чтобы не оставлять мусор на Рабочем столе
            used_old = temp_old
            try:
                os.rename(dst_abs, temp_old)
            except OSError:
                used_old = same_dir_old
                os.rename(dst_abs, same_dir_old)
            try:
                os.replace(tmp_new, dst_abs)
            except Exception:
                try:
                    os.rename(used_old, dst_abs)
                except OSError:
                    pass
                raise
            try:
                os.remove(used_old)
            except OSError:
                pass
            return True
    finally:
        if os.path.isfile(tmp_new):
            try:
                os.remove(tmp_new)
            except OSError:
                pass


def cleanup_stale_update_files(exe_path=None):
    """Удаляет оставшиеся временные файлы самообновления и lock-safe синхронизации рядом с бинарниками."""
    if exe_path is None:
        if not getattr(sys, "frozen", False):
            return 0
        exe_path = os.path.abspath(sys.executable)
    if not exe_path:
        return 0

    scan_dirs = []
    parent = os.path.dirname(exe_path)
    if parent and os.path.isdir(parent):
        scan_dirs.append(parent)

    if os.name == "nt":
        for extra_dir in _known_windows_install_dirs():
            if extra_dir and os.path.isdir(extra_dir):
                scan_dirs.append(extra_dir)

    seen_dirs = set()
    removed = 0
    for d in scan_dirs:
        key = os.path.normcase(os.path.abspath(d))
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        try:
            for name in os.listdir(d):
                low = name.lower()
                if not low.startswith("depatch"):
                    continue
                if any(
                    marker in low
                    for marker in (".update_new", ".update_old", ".update_tmp", ".sync_new.", ".sync_old.")
                ):
                    try:
                        os.remove(os.path.join(d, name))
                        removed += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return removed


def _known_windows_install_dirs():
    """Возвращает стандартный каталог установки DePatch на Windows (%LOCALAPPDATA%\\DePatch).

    Не дублирует бинарник на Рабочий стол или в Загрузки — там используются стандартные ярлыки .lnk.
    """
    if os.name != "nt":
        return []
    local_app = os.environ.get("LOCALAPPDATA", "")
    if not local_app:
        return []
    install_dir = os.path.realpath(os.path.join(local_app, "DePatch"))
    return [install_dir] if os.path.isdir(install_dir) else []


def _known_windows_install_copies(asset_name, exclude_path=""):
    """Возвращает существующие копии бинарника DePatch в стандартном каталоге установки Windows."""
    if os.name != "nt":
        return []
    expected_asset = get_expected_asset_name()
    names = []
    for nm in (expected_asset, asset_name, "DePatch.exe"):
        if nm and nm.lower().endswith(".exe") and nm not in names:
            names.append(nm)

    candidates = []
    for d in _known_windows_install_dirs():
        for nm in names:
            candidates.append(os.path.join(d, nm))

    excl_norm = os.path.normcase(os.path.abspath(exclude_path)) if exclude_path else ""
    out = []
    seen = set()
    for p in candidates:
        ap = os.path.abspath(p)
        key = os.path.normcase(ap)
        if key == excl_norm or key in seen:
            continue
        seen.add(key)
        if os.path.isfile(ap):
            out.append(ap)
    return out


def notify_windows_shell_icon_refresh():
    """Мгновенно (<0.1 мс) обновляет кэш иконок Проводника Windows через shell32.SHChangeNotify (без csc.exe)."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        shell32 = ctypes.windll.shell32
        shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        shell32.SHChangeNotify.restype = None
        shell32.SHChangeNotify(0x08000000, 0x0000, None, None)  # SHCNE_ASSOCCHANGED
        return True
    except Exception:
        return False


def _windows_existing_shortcut_paths(home):
    """Быстро проверяет возможные пути ярлыка DePatch.lnk на Windows (включая OneDrive и локализованный Рабочий стол)."""
    cands = [
        os.path.join(home, "Desktop", "DePatch.lnk"),
        os.path.join(home, "Рабочий стол", "DePatch.lnk"),
        os.path.join(home, "OneDrive", "Desktop", "DePatch.lnk"),
        os.path.join(home, "OneDrive", "Рабочий стол", "DePatch.lnk"),
    ]
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        cands.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "DePatch.lnk"))
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as k:
                for val_name in ("Desktop", "Programs"):
                    try:
                        raw, _ = winreg.QueryValueEx(k, val_name)
                        if raw:
                            folder = os.path.expandvars(str(raw))
                            cands.append(os.path.join(folder, "DePatch.lnk"))
                    except OSError:
                        pass
        except Exception:
            pass
    return [p for p in cands if p and os.path.isfile(p)]


def _windows_shortcut_needs_update(lnk_path, exe_path):
    """Быстро проверяет по бинарному .lnk, указывает ли он уже на exe_path (без запуска PowerShell)."""
    try:
        with open(lnk_path, "rb") as f:
            raw = f.read(32768)
    except OSError:
        return True
    if not raw:
        return True
    needle = os.path.abspath(exe_path).lower()
    if needle in raw.decode("latin1").lower():
        return False
    for offset in (0, 1):
        if needle in raw[offset:].decode("utf-16-le", errors="ignore").lower():
            return False
    return True


def sync_desktop_shortcuts(exe_path=None, create_if_missing=False, sync_copies=False):
    """Обновляет ярлыки (Рабочий стол / меню Пуск / .desktop) и синхронизирует старые копии DePatch."""
    if exe_path is None:
        if not getattr(sys, "frozen", False):
            return {"ok": False, "updated_shortcuts": 0, "synced_copies": 0}
        exe_path = os.path.abspath(sys.executable)
    if not exe_path or not os.path.isfile(exe_path):
        return {"ok": False, "updated_shortcuts": 0, "synced_copies": 0}

    updated_shortcuts = 0
    synced_copies = 0

    if os.name == "nt":
        asset_name = os.path.basename(exe_path)
        if sync_copies:
            cur_mtime = os.path.getmtime(exe_path)
            cur_size = os.path.getsize(exe_path)
            cur_ver = read_windows_exe_version(exe_path)[:3]
            if cur_ver == (0, 0, 0):
                cur_ver = _parse_version(VERSION)[:3]
            for copy_path in _known_windows_install_copies(asset_name, exclude_path=exe_path):
                try:
                    copy_ver = read_windows_exe_version(copy_path)[:3]
                    # Никогда не затираем более новую версию старым бинарником
                    if copy_ver > cur_ver and cur_ver != (0, 0, 0):
                        continue
                    need_sync = (
                        (cur_ver > copy_ver and cur_ver != (0, 0, 0))
                        or os.path.getsize(copy_path) != cur_size
                        or os.path.getmtime(copy_path) < cur_mtime
                    )
                    if need_sync and _replace_windows_file_locksafe(exe_path, copy_path):
                        synced_copies += 1
                except OSError:
                    pass

        # Проверяем, нужно ли вообще запускать PowerShell для ярлыков
        home = get_real_user_home()
        existing_lnks = _windows_existing_shortcut_paths(home)
        lnks_need_update = any(_windows_shortcut_needs_update(lnk, exe_path) for lnk in existing_lnks)

        if create_if_missing or lnks_need_update or (synced_copies > 0 and existing_lnks):
            ps = (
                "$ErrorActionPreference = 'SilentlyContinue'; "
                "$exe = $env:DEPATCH_LNK_EXE; "
                "$createMissing = ($env:DEPATCH_LNK_CREATE -eq '1'); "
                "$wd = [System.IO.Path]::GetDirectoryName($exe); "
                "$wsh = New-Object -ComObject WScript.Shell; "
                "$desktop = [Environment]::GetFolderPath('Desktop'); "
                "$startMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'DePatch.lnk'; "
                "$deskLnk = Join-Path $desktop 'DePatch.lnk'; "
                "$targets = @(); "
                "if ($createMissing -or (Test-Path -LiteralPath $deskLnk)) { $targets += $deskLnk }; "
                "if (Test-Path -LiteralPath $startMenu) { $targets += $startMenu }; "
                "$cnt = 0; "
                "$desc = 'DePatch ' + [char]0x2014 + ' Google Antigravity'; "
                "foreach ($lnk in $targets) { "
                "try { "
                "$sc = $wsh.CreateShortcut($lnk); "
                "if ($sc.TargetPath -ne $exe -or $sc.IconLocation -ne \"$exe,0\" -or $sc.WorkingDirectory -ne $wd) { "
                "$sc.TargetPath = $exe; "
                "$sc.WorkingDirectory = $wd; "
                "$sc.IconLocation = \"$exe,0\"; "
                "$sc.Description = $desc; "
                "$sc.Save(); "
                "$cnt++; "
                "} "
                "} catch {} "
                "}; "
                "Write-Output $cnt"
            )
            env = clean_pyinstaller_env()
            env["DEPATCH_LNK_EXE"] = exe_path
            env["DEPATCH_LNK_CREATE"] = "1" if create_if_missing else "0"
            try:
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps],
                    env=env,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                )
                if r.returncode == 0 and (r.stdout or "").strip().isdigit():
                    updated_shortcuts = int(r.stdout.strip())
            except Exception:
                pass
            if updated_shortcuts > 0 or synced_copies > 0:
                notify_windows_shell_icon_refresh()
        return {"ok": True, "updated_shortcuts": updated_shortcuts, "synced_copies": synced_copies}

    from patcher.utils.file import fix_posix_permissions

    # macOS: обновляем ярлыки-лаунчеры DePatch.command у реального пользователя (без подмены на /var/root под sudo)
    if sys.platform == "darwin":
        home = get_real_user_home()
        cmd_files = [
            os.path.join(home, "Applications", "DePatch.command"),
            os.path.join(home, "Desktop", "DePatch.command"),
        ]
        quoted_exe = exe_path.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
        launcher_body = f'#!/usr/bin/env bash\nexec "{quoted_exe}" --gui\n'
        for cf in cmd_files:
            if not os.path.isfile(cf):
                continue
            try:
                with open(cf, "w", encoding="utf-8", newline="\n") as f:
                    f.write(launcher_body)
                os.chmod(cf, 0o755)
                fix_posix_permissions(cf)
                updated_shortcuts += 1
            except OSError:
                pass
        return {"ok": True, "updated_shortcuts": updated_shortcuts, "synced_copies": synced_copies}

    # Linux: обновляем существующие .desktop ярлыки реального пользователя, если они есть
    if os.name == "posix":
        home = get_real_user_home()
        desktop_files = [
            os.path.join(home, ".local", "share", "applications", "depatch.desktop"),
            os.path.join(home, "Desktop", "DePatch.desktop"),
        ]
        escaped_exe = exe_path.replace("\\", "\\\\").replace('"', '\\"')
        for df in desktop_files:
            if not os.path.isfile(df):
                continue
            try:
                with open(df, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                out_lines = [f'Exec="{escaped_exe}"\n' if ln.startswith("Exec=") else ln for ln in lines]
                with open(df, "w", encoding="utf-8", newline="\n") as f:
                    f.writelines(out_lines)
                fix_posix_permissions(df)
                updated_shortcuts += 1
            except OSError:
                pass
    return {"ok": True, "updated_shortcuts": updated_shortcuts, "synced_copies": synced_copies}


def _windows_update_log_path():
    try:
        from patcher.core.engine import get_state_dir
        return os.path.join(get_state_dir(), "update_apply.log")
    except Exception:
        return os.path.join(tempfile.gettempdir(), "depatch_update_apply.log")


def _append_windows_update_log(msg):
    log_path = _windows_update_log_path()
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {msg}\n")
    except OSError:
        pass


def _windows_self_replace_inplace(src_path, dst_path):
    """Заменяет работающий .exe через атомарное NTFS-переименование прямо из Python (без PowerShell)."""
    if not os.path.isfile(src_path) or not os.path.isfile(dst_path):
        return False

    old_path = f"{dst_path}.update_old.{os.getpid()}"
    try:
        if os.path.exists(old_path):
            os.remove(old_path)
    except OSError:
        old_path = f"{dst_path}.update_old.{os.getpid()}.{int(time.time() * 1000)}"

    _append_windows_update_log(f"In-place self-replace: {src_path} -> {dst_path}")
    try:
        os.replace(dst_path, old_path)
    except OSError as e:
        _append_windows_update_log(f"In-place rename fallback needed: {e}")
        return False

    try:
        os.replace(src_path, dst_path)
    except OSError as e:
        # Откатываем исходный бинарник на место, чтобы приложение не осталось без exe
        try:
            if os.path.exists(old_path) and not os.path.exists(dst_path):
                os.replace(old_path, dst_path)
        except OSError:
            pass
        _append_windows_update_log(f"In-place move failed (rolled back): {e}")
        return False

    _append_windows_update_log("Binary replaced successfully (native NTFS rename).")
    try:
        sync_desktop_shortcuts(dst_path, create_if_missing=False, sync_copies=True)
    except Exception:
        pass

    env = clean_pyinstaller_env()
    env["DEPATCH_RELAUNCH"] = "1"
    relaunch_cwd = os.path.dirname(dst_path) or None
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    )
    try:
        subprocess.Popen(
            [dst_path],
            cwd=relaunch_cwd if (relaunch_cwd and os.path.isdir(relaunch_cwd)) else None,
            env=env,
            creationflags=flags,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _append_windows_update_log(f"Relaunched (native): {dst_path}")
    except OSError as e:
        _append_windows_update_log(f"Binary replaced, but auto-relaunch failed: {e}")
    return True


def _spawn_windows_self_replace(src_path, dst_path):
    """Запасной PowerShell-сценарий замены .exe (только если NTFS rename-aside заблокирован)."""
    main_pid = os.getpid()
    pids = [str(main_pid)]
    ppid = os.getppid()
    if ppid and ppid > 4 and ppid != main_pid:
        pids.append(str(ppid))

    asset_name = os.path.basename(dst_path)
    sync_copies = _known_windows_install_copies(asset_name, exclude_path=dst_path)
    log_path = _windows_update_log_path()

    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "$src = $env:DEPATCH_UPD_SRC\n"
        "$dst = $env:DEPATCH_UPD_DST\n"
        "$log = $env:DEPATCH_UPD_LOG\n"
        "$mainPid = [int]$env:DEPATCH_UPD_MAIN_PID\n"
        "$syncList = @($env:DEPATCH_UPD_SYNC -split '\\|' | Where-Object { $_.Trim() })\n"
        "$pids = @($env:DEPATCH_UPD_PIDS -split ',' | Where-Object { $_ -match '^\\d+$' } | ForEach-Object { [int]$_ })\n"
        "function Write-UpdLog($m) { if ($log) { try { [System.IO.File]::AppendAllText($log, \"[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $m`n\", (New-Object System.Text.UTF8Encoding($false))) } catch {} } }\n"
        "Write-UpdLog \"Start fallback self-replace: $src -> $dst (wait pids: $($pids -join ','))\"\n"
        "$deadline = (Get-Date).AddSeconds(20)\n"
        "while ((Get-Date) -lt $deadline) {\n"
        "  $alive = $false\n"
        "  foreach ($p in $pids) {\n"
        "    $proc = Get-Process -Id $p -ErrorAction SilentlyContinue\n"
        "    if ($proc) {\n"
        "      if ($p -eq $mainPid -or $proc.ProcessName -like 'DePatch*' -or $proc.Path -eq $dst) {\n"
        "        $alive = $true\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  if (-not $alive) { break }\n"
        "  Start-Sleep -Milliseconds 200\n"
        "}\n"
        "$allTargets = @($dst) + $syncList\n"
        "Get-Process | Where-Object { $allTargets -contains $_.Path } | Stop-Process -Force -ErrorAction SilentlyContinue\n"
        "Start-Sleep -Milliseconds 250\n"
        "$moved = $false\n"
        "for ($i = 0; $i -lt 35; $i++) {\n"
        "  try {\n"
        "    Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop\n"
        "    $moved = $true\n"
        "    break\n"
        "  } catch {\n"
        "    # Запасной NTFS-перенос старого файла в сторону\n"
        "    try {\n"
        "      $oldTmp = \"$dst.update_old.$i\"\n"
        "      Move-Item -LiteralPath $dst -Destination $oldTmp -Force -ErrorAction Stop\n"
        "      try {\n"
        "        Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop\n"
        "      } catch {\n"
        "        try { Move-Item -LiteralPath $oldTmp -Destination $dst -Force -ErrorAction SilentlyContinue } catch {}\n"
        "        throw\n"
        "      }\n"
        "      Remove-Item -LiteralPath $oldTmp -Force -ErrorAction SilentlyContinue\n"
        "      $moved = $true\n"
        "      break\n"
        "    } catch {\n"
        "      Start-Sleep -Milliseconds 300\n"
        "    }\n"
        "  }\n"
        "}\n"
        "if ($moved) {\n"
        "  Write-UpdLog 'Binary replaced successfully (fallback).'\n"
        "  foreach ($cp in $syncList) {\n"
        "    try {\n"
        "      Copy-Item -LiteralPath $dst -Destination $cp -Force -ErrorAction Stop\n"
        "      Write-UpdLog \"Synced copy: $cp\"\n"
        "    } catch {\n"
        "      try {\n"
        "        $cpOld = \"$cp.sync_old.$PID\"\n"
        "        Move-Item -LiteralPath $cp -Destination $cpOld -Force -ErrorAction Stop\n"
        "        Copy-Item -LiteralPath $dst -Destination $cp -Force -ErrorAction Stop\n"
        "        Remove-Item -LiteralPath $cpOld -Force -ErrorAction SilentlyContinue\n"
        "        Write-UpdLog \"Synced locked copy via rename-aside: $cp\"\n"
        "      } catch { Write-UpdLog \"Skip sync $cp : $_\" }\n"
        "    }\n"
        "  }\n"
        "  $wd = [System.IO.Path]::GetDirectoryName($dst)\n"
        "  $desc = 'DePatch ' + [char]0x2014 + ' Google Antigravity'\n"
        "  try {\n"
        "    $wsh = New-Object -ComObject WScript.Shell\n"
        "    $deskLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'DePatch.lnk'\n"
        "    $startLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'DePatch.lnk'\n"
        "    $lnks = @()\n"
        "    if (Test-Path -LiteralPath $deskLnk) { $lnks += $deskLnk }\n"
        "    if (Test-Path -LiteralPath $startLnk) { $lnks += $startLnk }\n"
        "    foreach ($lnk in $lnks) {\n"
        "      $sc = $wsh.CreateShortcut($lnk)\n"
        "      $sc.TargetPath = $dst\n"
        "      $sc.WorkingDirectory = $wd\n"
        "      $sc.IconLocation = \"$dst,0\"\n"
        "      $sc.Description = $desc\n"
        "      $sc.Save()\n"
        "    }\n"
        "    Write-UpdLog 'Desktop shortcuts refreshed.'\n"
        "  } catch { Write-UpdLog \"Shortcut update warning: $_\" }\n"
        "  Get-ChildItem Env: | Where-Object { $_.Name -like '_PYI_*' -or $_.Name -eq '_MEIPASS' -or $_.Name -eq '_MEIPASS2' } | Remove-Item -ErrorAction SilentlyContinue\n"
        "  $env:PYINSTALLER_RESET_ENVIRONMENT = '1'\n"
        "  $env:DEPATCH_RELAUNCH = '1'\n"
        "  try {\n"
        "    Start-Process -FilePath $dst -WorkingDirectory $wd -ErrorAction Stop\n"
        "    Write-UpdLog \"Relaunched: $dst\"\n"
        "  } catch {\n"
        "    Write-UpdLog \"Start-Process failed: $_\"\n"
        "    try {\n"
        "      Start-Process -FilePath $dst -WorkingDirectory $wd -Verb RunAs -ErrorAction Stop\n"
        "      Write-UpdLog \"Relaunched via RunAs: $dst\"\n"
        "    } catch {\n"
        "      try { Start-Process -FilePath 'explorer.exe' -ArgumentList @(\"`\"$dst`\"\") } catch {}\n"
        "    }\n"
        "  }\n"
        "} else {\n"
        "  Write-UpdLog 'ERROR: failed to replace binary after retries.'\n"
        "}\n"
        "if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }\n"
    )
    fd, ps_path = tempfile.mkstemp(prefix="depatch_upd_", suffix=".ps1")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(ps_script)

    env = clean_pyinstaller_env()
    env["DEPATCH_UPD_SRC"] = src_path
    env["DEPATCH_UPD_DST"] = dst_path
    env["DEPATCH_UPD_MAIN_PID"] = str(main_pid)
    env["DEPATCH_UPD_PIDS"] = ",".join(pids)
    env["DEPATCH_UPD_SYNC"] = "|".join(sync_copies)
    env["DEPATCH_UPD_LOG"] = log_path

    # ВАЖНО: НЕ использовать DETACHED_PROCESS с powershell.exe — он молча завершает PowerShell 5.1 без выполнения!
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    )
    subprocess.Popen(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path],
        env=env,
        creationflags=flags,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _find_source_project_root():
    """Возвращает корень исходников DePatch при запуске не из PyInstaller-бинаря."""
    here = os.path.abspath(os.path.dirname(__file__))
    # .../source/patcher/utils -> корень на 3 уровня выше
    cand = os.path.abspath(os.path.join(here, "..", "..", ".."))
    if os.path.isfile(os.path.join(cand, "source", "patcher", "constants.py")):
        return cand
    return ""


def _apply_source_zip_update(zip_path, project_root):
    """Безопасно распаковывает архив релиза GitHub поверх каталога исходников (с защитой от zip-slip и симлинков)."""
    from patcher.utils.file import fix_posix_permissions

    skip_top = {".git", ".venv", ".venv-build", "__pycache__", ".idea", ".vscode"}
    with tempfile.TemporaryDirectory(prefix="depatch_src_upd_") as tmp_dir:
        tmp_abs = os.path.abspath(tmp_dir)
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                raw_name = member.filename or ""
                norm = os.path.normpath(raw_name).replace("\\", "/")
                is_symlink = ((member.external_attr >> 16) & 0o170000) == 0o120000
                if (
                    is_symlink
                    or ":" in raw_name
                    or norm.startswith("..")
                    or norm.startswith("/")
                    or os.path.isabs(norm)
                    or "/../" in f"/{norm}/"
                ):
                    raise ValueError(f"Небезопасный путь в архиве обновления: {member.filename}")
                target_extract = os.path.abspath(os.path.join(tmp_abs, member.filename))
                if os.path.commonpath([tmp_abs, target_extract]) != tmp_abs:
                    raise ValueError(f"Выход за пределы временного каталога архива: {member.filename}")
            zf.extractall(tmp_abs)

        entries = [os.path.join(tmp_abs, e) for e in os.listdir(tmp_abs)]
        dirs = [e for e in entries if os.path.isdir(e)]
        src_root = dirs[0] if len(dirs) == 1 else tmp_abs

        if not os.path.isfile(os.path.join(src_root, "source", "patcher", "constants.py")):
            raise ValueError("Архив релиза не содержит структуру source/patcher/.")

        updated_files = 0
        for root, dirnames, filenames in os.walk(src_root):
            rel_dir = os.path.relpath(root, src_root)
            top_part = rel_dir.split(os.sep)[0] if rel_dir != "." else ""
            if top_part in skip_top:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in skip_top]

            dst_dir = project_root if rel_dir == "." else os.path.join(project_root, rel_dir)
            os.makedirs(dst_dir, exist_ok=True)
            fix_posix_permissions(dst_dir)
            for fname in filenames:
                src_f = os.path.join(root, fname)
                dst_f = os.path.join(dst_dir, fname)
                shutil.copy2(src_f, dst_f)
                if os.name == "posix" and (fname.endswith(".sh") or fname.endswith(".command")):
                    try:
                        os.chmod(dst_f, 0o755)
                    except OSError:
                        pass
                fix_posix_permissions(dst_f)
                updated_files += 1
        return updated_files


def _relaunch_source_process():
    """Перезапускает текущий Python-процесс DePatch после обновления исходников."""
    py = sys.executable
    if os.name == "nt":
        pyw = os.path.join(os.path.dirname(py), "pythonw.exe")
        if os.path.isfile(pyw) and "--cli" not in sys.argv:
            py = pyw
    cmd = [py] + list(sys.argv)
    env = clean_pyinstaller_env()
    env["DEPATCH_RELAUNCH"] = "1"
    if os.name == "nt":
        flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
        subprocess.Popen(cmd, env=env, creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen(cmd, env=env, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def perform_self_update(release_info=None, on_progress=None, on_status=None):
    """Скачивает последний релиз DePatch с GitHub, проверяет целостность, обновляет файлы и запускает новую версию."""
    def _notify(msg):
        if on_status:
            try:
                on_status(msg)
            except Exception:
                pass

    _notify("Получение информации о релизе на GitHub...")
    rel = release_info or LAST_RELEASE_INFO or _fetch_latest_release_info(timeout=10)
    if not rel or not rel.get("tag"):
        return {
            "ok": False,
            "updated": False,
            "restart_required": False,
            "message": "Не удалось получить релиз с GitHub. Проверьте интернет или VPN.",
        }

    tag = rel["tag"]
    if not _is_newer_version(tag, VERSION):
        return {
            "ok": True,
            "updated": False,
            "restart_required": False,
            "tag": tag,
            "message": f"Уже установлена актуальная версия DePatch v{VERSION}.",
        }

    try:
        from patcher.core.guard import append_guard_log, _stop_running_guard
    except Exception:
        def append_guard_log(_m):
            return None

        def _stop_running_guard():
            return False

    # Режим 1: автономный бинарник (PyInstaller)
    if getattr(sys, "frozen", False):
        target_exe = os.path.realpath(sys.executable) if os.path.islink(sys.executable) else os.path.abspath(sys.executable)
        asset, sums_url = select_release_asset(rel)
        if not asset or not asset.get("url"):
            msg = "В релизе GitHub не найден бинарник для текущей платформы."
            append_guard_log(f"[Самообновление] Ошибка: {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        asset_name = asset["name"]
        tmp_path = f"{target_exe}.update_new"
        cleanup_stale_update_files(target_exe)

        try:
            _notify(f"Скачивание {asset_name} ({tag})...")
            size_bytes, actual_sha = _download_file(asset["url"], tmp_path, on_progress=on_progress, timeout=120)
        except Exception as e:
            if os.path.isfile(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            msg = f"Не удалось скачать {asset_name}: {e}"
            append_guard_log(f"[Самообновление] Ошибка: {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        if size_bytes < 512 * 1024:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            msg = "Скачанный файл обновления повреждён или неполный."
            append_guard_log(f"[Самообновление] Ошибка: {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        expected_sha = None
        if sums_url:
            _notify("Проверка контрольной суммы SHA-256...")
            expected_sha = _fetch_expected_sha256(sums_url, asset_name, timeout=10)
        if not expected_sha and asset.get("sha256") and _SHA256_HEX_RE.match(str(asset["sha256"]).lower()):
            expected_sha = str(asset["sha256"]).lower()

        sums_explicit_in_release = bool(sums_url)
        if sums_explicit_in_release and not expected_sha:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            msg = "Не удалось проверить контрольную сумму SHA-256 релиза — обновление отменено."
            append_guard_log(f"[Самообновление] Ошибка: {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        if expected_sha and actual_sha != expected_sha:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            msg = "Контрольная сумма SHA-256 не совпала — обновление отменено."
            append_guard_log(f"[Самообновление] Ошибка: {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        _notify("Установка обновления и перезапуск...")
        try:
            _stop_running_guard()
        except Exception:
            pass
        _write_installed_release_tag(tag)
        append_guard_log(f"[Самообновление] Скачан DePatch {tag} ({asset_name}) — выполняется замена и перезапуск.")

        try:
            if os.name == "nt":
                if not _windows_self_replace_inplace(tmp_path, target_exe):
                    _spawn_windows_self_replace(tmp_path, target_exe)
            else:
                from patcher.utils.file import fix_posix_permissions

                os.chmod(tmp_path, 0o755)
                fix_posix_permissions(tmp_path)
                os.replace(tmp_path, target_exe)
                fix_posix_permissions(target_exe)
                if sys.platform == "darwin":
                    xattr_bin = shutil.which("xattr") or "/usr/bin/xattr"
                    subprocess.run([xattr_bin, "-d", "com.apple.quarantine", target_exe], capture_output=True, timeout=5)
                sync_desktop_shortcuts(target_exe, create_if_missing=False, sync_copies=False)
                env = clean_pyinstaller_env()
                env["DEPATCH_RELAUNCH"] = "1"
                relaunch_cwd = os.path.dirname(target_exe) or None
                subprocess.Popen(
                    [target_exe],
                    cwd=relaunch_cwd if (relaunch_cwd and os.path.isdir(relaunch_cwd)) else None,
                    env=env,
                    start_new_session=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except Exception as e:
            msg = f"Ошибка установки обновления: {e}"
            append_guard_log(f"[Самообновление] {msg}")
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": msg,
            }

        return {
            "ok": True,
            "updated": True,
            "restart_required": True,
            "tag": tag,
            "message": f"Обновление DePatch {tag} установлено — перезапускаюсь...",
        }

    # Режим 2: запуск из исходников / распакованного архива
    project_root = _find_source_project_root()
    if not project_root:
        return {
            "ok": False,
            "updated": False,
            "restart_required": False,
            "message": "Не удалось определить каталог установки DePatch для самообновления.",
        }

    git_dir = os.path.join(project_root, ".git")
    if os.path.isdir(git_dir) and shutil.which("git"):
        _notify(f"Обновление Git-репозитория до {tag}...")
        try:
            st = subprocess.run(
                ["git", "-C", project_root, "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if st.returncode == 0 and st.stdout.strip():
                msg = "В локальном Git-репозитории есть незакоммиченные правки — выполните git pull вручную."
                append_guard_log(f"[Самообновление] Пропущено: {msg}")
                return {
                    "ok": False,
                    "updated": False,
                    "restart_required": False,
                    "message": msg,
                }
            pull = subprocess.run(
                ["git", "-C", project_root, "pull", "--ff-only"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            if pull.returncode == 0:
                _write_installed_release_tag(tag)
                try:
                    _stop_running_guard()
                except Exception:
                    pass
                append_guard_log(f"[Самообновление] Исходники обновлены через git pull до {tag}.")
                _relaunch_source_process()
                return {
                    "ok": True,
                    "updated": True,
                    "restart_required": True,
                    "tag": tag,
                    "message": f"DePatch обновлён до {tag} — перезапускаюсь...",
                }
        except Exception:
            pass

    zip_url = rel.get("zipball_url") or f"https://github.com/{GITHUB_REPO}/archive/refs/tags/{tag}.zip"
    tmp_zip = ""
    try:
        fd, tmp_zip = tempfile.mkstemp(prefix="depatch_update_", suffix=".zip")
        os.close(fd)
        _notify(f"Скачивание исходников DePatch {tag}...")
        _download_file(zip_url, tmp_zip, on_progress=on_progress, timeout=60)
        _notify("Обновление файлов DePatch...")
        cnt = _apply_source_zip_update(tmp_zip, project_root)
        _write_installed_release_tag(tag)
        try:
            _stop_running_guard()
        except Exception:
            pass
        append_guard_log(f"[Самообновление] Обновлено файлов исходников: {cnt} ({tag}).")
        _relaunch_source_process()
        return {
            "ok": True,
            "updated": True,
            "restart_required": True,
            "tag": tag,
            "message": f"Файлы DePatch обновлены до {tag} — перезапускаюсь...",
        }
    except Exception as e:
        msg = f"Не удалось обновить файлы с GitHub: {e}"
        append_guard_log(f"[Самообновление] Ошибка: {msg}")
        return {
            "ok": False,
            "updated": False,
            "restart_required": False,
            "message": msg,
        }
    finally:
        if tmp_zip and os.path.isfile(tmp_zip):
            try:
                os.remove(tmp_zip)
            except OSError:
                pass


def open_releases_page():
    """Открывает страницу релизов GitHub в браузере по умолчанию."""
    webbrowser.open(RELEASES_URL)
    ok(f"Открываем: {color(RELEASES_URL, COLOR_CYAN)}")


def open_issues_page():
    """Открывает страницу GitHub Issues в браузере по умолчанию."""
    webbrowser.open(ISSUES_URL)
    ok(f"Открываем: {color(ISSUES_URL, COLOR_CYAN)}")


def handle_patch_failure():
    """Обработка ошибки патчинга или отсутствия сигнатуры."""
    from patcher.cli import confirmed

    safe_print()
    info("Проверяем наличие обновлений DePatch...")
    has_update = check_for_updates(silent=True)

    if has_update and isinstance(LAST_UPDATE_RESULT, tuple) and LAST_UPDATE_RESULT[0] == "update_available":
        _, tag, url = LAST_UPDATE_RESULT
        info(f"Доступно обновление DePatch: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
        hint(f"Скачать: {color(url, COLOR_CYAN)}")
        if confirmed("Вышло обновление DePatch. Открыть страницу релизов для скачивания?"):
            webbrowser.open(url or RELEASES_URL)
            ok(f"Открываем: {color(url or RELEASES_URL, COLOR_CYAN)}")
    else:
        if LAST_UPDATE_RESULT == "up_to_date":
            ok(f"Вы используете последнюю версию DePatch (v{VERSION}).")

        hint(f"Трекер проблем: {color(ISSUES_URL, COLOR_CYAN)}")
        if confirmed("Открыть GitHub, чтобы сообщить о проблеме?"):
            webbrowser.open(ISSUES_URL)
            ok(f"Открываем: {color(ISSUES_URL, COLOR_CYAN)}")
