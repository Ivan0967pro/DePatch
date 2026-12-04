import os
import sys
import json
import time
import base64
import shutil
import hashlib
import zipfile
import platform
import tempfile
import subprocess
import urllib.request
import urllib.error
import webbrowser

from patcher.constants import VERSION, COLOR_CYAN, COLOR_GREEN, COLOR_YELLOW, COLOR_RED, COLOR_BOLD, COLOR_UNDERLINE
from patcher.utils.console import color, link, info, ok, warn, err, hint, _frame_border, _frame_row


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
    print(f"  {_frame_border('╔', '═', '╗', COLOR_YELLOW)}")
    print(f"  {_frame_row(color('ВНИМАНИЕ: ошибка проверки обновлений', COLOR_YELLOW, COLOR_BOLD), accent=COLOR_YELLOW)}")
    print(f"  {_frame_row(color('Включите VPN для доступа к GitHub', COLOR_CYAN, COLOR_BOLD), accent=COLOR_YELLOW)}")
    print(f"  {_frame_row(color(f'Бесплатный VPN: {vpn_link}', COLOR_CYAN), accent=COLOR_YELLOW)}")
    print(f"  {_frame_border('╚', '═', '╝', COLOR_YELLOW)}")
    print()


def print_update_status_notice():
    """Печатает статус обновлений или предупреждение о сетевой ошибке в главном меню."""
    if LAST_UPDATE_RESULT == "network_error":
        print_network_error_banner()
    elif isinstance(LAST_UPDATE_RESULT, tuple) and LAST_UPDATE_RESULT[0] == "update_available":
        _, tag, url = LAST_UPDATE_RESULT
        info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
        hint(f"Скачать: {color(url, COLOR_CYAN)}")
        print()
    elif LAST_UPDATE_RESULT == "up_to_date":
        ok(f"Установлена актуальная версия DePatch (v{VERSION})")
        print()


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
                    assets.append({
                        "name": a["name"],
                        "url": a["browser_download_url"],
                        "size": int(a.get("size") or 0),
                    })
            return {
                "tag": tag,
                "html_url": html_url,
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

    current = _parse_version(VERSION)
    latest = _parse_version(tag)

    if latest > current:
        LAST_UPDATE_RESULT = ("update_available", tag, url)
        if not silent:
            info(f"Доступна новая версия: {color(tag, COLOR_GREEN, COLOR_BOLD)} (текущая: {color(VERSION, COLOR_YELLOW)})")
            hint(f"Скачать: {color(url, COLOR_CYAN)}")
        return True

    LAST_UPDATE_RESULT = "up_to_date"
    if not silent:
        ok(f"Уже установлена актуальная версия DePatch (v{VERSION})")
    return False


def get_expected_asset_name(sys_platform=None, machine=None):
    """Возвращает имя бинарного ассета GitHub Release для текущей ОС и архитектуры."""
    plat = (sys_platform or sys.platform).lower()
    arch_raw = (machine or platform.machine() or "").lower()
    if plat.startswith("win") and not machine:
        arch_raw = (os.environ.get("PROCESSOR_ARCHITECTURE") or arch_raw).lower()
    arch = "arm64" if arch_raw in ("arm64", "aarch64") else "x64"

    if plat.startswith("win"):
        return f"DePatch_Windows_{arch}.exe"
    if plat == "darwin":
        return "DePatch_macOS"
    return f"DePatch_Linux_{arch}"


def select_release_asset(release_info, expected_name=None):
    """Подбирает URL бинарника для текущей платформы и URL SHA256SUMS.txt из метаданных релиза."""
    if not isinstance(release_info, dict):
        return None, None
    tag = (release_info.get("tag") or "").strip()
    target_name = expected_name or get_expected_asset_name()
    assets = release_info.get("assets") or []

    matched = None
    sums_url = None
    for a in assets:
        name = a.get("name", "")
        if name == "SHA256SUMS.txt" or name.lower() == "sha256sums.txt":
            sums_url = a.get("url")
        if name == target_name or name.lower() == target_name.lower():
            matched = a

    if matched is None and tag:
        matched = {
            "name": target_name,
            "url": f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/{target_name}",
            "size": 0,
        }
    return matched, sums_url


def _parse_sha256sums(text, asset_name):
    """Ищет контрольную сумму SHA-256 для конкретного файла в SHA256SUMS.txt."""
    want = asset_name.lower()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].strip().lower()
            fname = parts[-1].lstrip("*").strip().lower()
            if fname == want and len(digest) == 64:
                return digest
    return None


def _fetch_expected_sha256(sums_url, asset_name, timeout=10):
    if not sums_url:
        return None
    req = urllib.request.Request(sums_url, headers={"User-Agent": f"DePatch/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
        return _parse_sha256sums(txt, asset_name)
    except Exception:
        return None


def _download_file(url, dest_path, on_progress=None, timeout=60, retries=2):
    """Скачивает файл по HTTPS (с ретраями и буфером 256 КБ), вычисляет SHA-256 и отдаёт прогресс."""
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


def cleanup_stale_update_files(exe_path=None):
    """Удаляет оставшиеся временные файлы самообновления рядом с бинарником."""
    if exe_path is None:
        if not getattr(sys, "frozen", False):
            return 0
        exe_path = os.path.abspath(sys.executable)
    if not exe_path:
        return 0
    parent = os.path.dirname(exe_path)
    base = os.path.basename(exe_path)
    if not parent or not os.path.isdir(parent):
        return 0
    removed = 0
    prefixes = (base + ".update_new", base + ".update_old", base + ".update_tmp")
    try:
        for name in os.listdir(parent):
            if any(name.startswith(p) for p in prefixes):
                try:
                    os.remove(os.path.join(parent, name))
                    removed += 1
                except OSError:
                    pass
    except OSError:
        pass
    return removed


def _known_windows_install_copies(asset_name, exclude_path=""):
    """Возвращает существующие копии бинарника DePatch в стандартных папках Windows (Загрузки, LocalAppData)."""
    if os.name != "nt" or not asset_name:
        return []
    candidates = []
    # Реальная папка "Загрузки" (учитывает перенос пользователем)
    dl_dir = ""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as k:
            val, _ = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")
            if val:
                dl_dir = os.path.expandvars(str(val))
    except Exception:
        pass
    if not dl_dir:
        dl_dir = os.path.join(os.path.expanduser("~"), "Downloads")
    candidates.append(os.path.join(dl_dir, asset_name))

    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        candidates.append(os.path.join(local_app, "DePatch", asset_name))

    for desk_dir in (
        os.path.join(os.path.expanduser("~"), "Desktop"),
        os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop"),
    ):
        if os.path.isdir(desk_dir):
            candidates.append(os.path.join(desk_dir, asset_name))
            candidates.append(os.path.join(desk_dir, "DePatch.exe"))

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


def sync_desktop_shortcuts(exe_path=None, create_if_missing=False, sync_copies=True):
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
            for copy_path in _known_windows_install_copies(asset_name, exclude_path=exe_path):
                try:
                    # Синхронизируем только более старые или отличающиеся копии
                    if os.path.getsize(copy_path) != cur_size or os.path.getmtime(copy_path) < cur_mtime:
                        shutil.copy2(exe_path, copy_path)
                        synced_copies += 1
                except OSError:
                    pass

        # Проверяем, нужно ли вообще дёргать PowerShell для ярлыков (быстрая проверка наличия .lnk)
        home = os.path.expanduser("~")
        desktop_lnk = os.path.join(home, "Desktop", "DePatch.lnk")
        onedrive_lnk = os.path.join(home, "OneDrive", "Desktop", "DePatch.lnk")
        appdata = os.environ.get("APPDATA", "")
        start_lnk = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "DePatch.lnk") if appdata else ""
        has_any_lnk = any(p and os.path.isfile(p) for p in (desktop_lnk, onedrive_lnk, start_lnk))

        if create_if_missing or has_any_lnk or synced_copies > 0:
            ps = (
                "$ErrorActionPreference = 'SilentlyContinue'\n"
                "$exe = $env:DEPATCH_LNK_EXE\n"
                "$createMissing = ($env:DEPATCH_LNK_CREATE -eq '1')\n"
                "$wd = Split-Path -Parent $exe\n"
                "$wsh = New-Object -ComObject WScript.Shell\n"
                "$desktop = [Environment]::GetFolderPath('Desktop')\n"
                "$startMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'DePatch.lnk'\n"
                "$deskLnk = Join-Path $desktop 'DePatch.lnk'\n"
                "$targets = @()\n"
                "if ($createMissing -or (Test-Path -LiteralPath $deskLnk)) { $targets += $deskLnk }\n"
                "if (Test-Path -LiteralPath $startMenu) { $targets += $startMenu }\n"
                "$cnt = 0\n"
                "foreach ($lnk in $targets) {\n"
                "  try {\n"
                "    $sc = $wsh.CreateShortcut($lnk)\n"
                "    if ($sc.TargetPath -ne $exe -or $sc.IconLocation -ne \"$exe,0\" -or $sc.WorkingDirectory -ne $wd) {\n"
                "      $sc.TargetPath = $exe\n"
                "      $sc.WorkingDirectory = $wd\n"
                "      $sc.IconLocation = \"$exe,0\"\n"
                "      $sc.Description = 'DePatch — Google Antigravity'\n"
                "      $sc.Save()\n"
                "      $cnt++\n"
                "    }\n"
                "  } catch {}\n"
                "}\n"
                "Write-Output $cnt\n"
            )
            encoded = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
            env = os.environ.copy()
            env["DEPATCH_LNK_EXE"] = exe_path
            env["DEPATCH_LNK_CREATE"] = "1" if create_if_missing else "0"
            try:
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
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

    # macOS: обновляем ярлыки-лаунчеры DePatch.command, если пользователь ставил через быстрый установщик
    if sys.platform == "darwin":
        home = os.path.expanduser("~")
        cmd_files = [
            os.path.join(home, "Applications", "DePatch.command"),
            os.path.join(home, "Desktop", "DePatch.command"),
        ]
        launcher_body = f'#!/bin/bash\nexec "{exe_path}" --gui\n'
        for cf in cmd_files:
            if not os.path.isfile(cf):
                continue
            try:
                with open(cf, "w", encoding="utf-8", newline="\n") as f:
                    f.write(launcher_body)
                os.chmod(cf, 0o755)
                updated_shortcuts += 1
            except OSError:
                pass
        return {"ok": True, "updated_shortcuts": updated_shortcuts, "synced_copies": synced_copies}

    # Linux: обновляем существующие .desktop ярлыки, если они есть
    if os.name == "posix":
        home = os.path.expanduser("~")
        desktop_files = [
            os.path.join(home, ".local", "share", "applications", "depatch.desktop"),
            os.path.join(home, "Desktop", "DePatch.desktop"),
        ]
        for df in desktop_files:
            if not os.path.isfile(df):
                continue
            try:
                with open(df, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                out_lines = [f'Exec="{exe_path}"\n' if ln.startswith("Exec=") else ln for ln in lines]
                with open(df, "w", encoding="utf-8", newline="\n") as f:
                    f.writelines(out_lines)
                updated_shortcuts += 1
            except OSError:
                pass
    return {"ok": True, "updated_shortcuts": updated_shortcuts, "synced_copies": synced_copies}


def _spawn_windows_self_replace(src_path, dst_path):
    """Запускает скрытый PowerShell-процесс для замены .exe, синхронизации копий/ярлыков и гарантированного перезапуска."""
    pids = [str(os.getpid())]
    ppid = os.getppid()
    if ppid and ppid > 4 and ppid != os.getpid():
        pids.append(str(ppid))

    asset_name = os.path.basename(dst_path)
    sync_copies = _known_windows_install_copies(asset_name, exclude_path=dst_path)

    log_path = ""
    try:
        from patcher.core.engine import get_state_dir
        log_path = os.path.join(get_state_dir(), "update_apply.log")
    except Exception:
        log_path = os.path.join(tempfile.gettempdir(), "depatch_update_apply.log")

    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "$src = $env:DEPATCH_UPD_SRC\n"
        "$dst = $env:DEPATCH_UPD_DST\n"
        "$log = $env:DEPATCH_UPD_LOG\n"
        "$syncList = @($env:DEPATCH_UPD_SYNC -split '\\|' | Where-Object { $_.Trim() })\n"
        "$pids = @($env:DEPATCH_UPD_PIDS -split ',' | Where-Object { $_ -match '^\\d+$' } | ForEach-Object { [int]$_ })\n"
        "function Write-UpdLog($m) { if ($log) { try { Add-Content -LiteralPath $log -Value \"[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $m\" -Encoding UTF8 } catch {} } }\n"
        "Write-UpdLog \"Start self-replace: $src -> $dst (wait pids: $($pids -join ','))\"\n"
        "$deadline = (Get-Date).AddSeconds(20)\n"
        "while ((Get-Date) -lt $deadline) {\n"
        "  $alive = $false\n"
        "  foreach ($p in $pids) {\n"
        "    if (Get-Process -Id $p -ErrorAction SilentlyContinue) { $alive = $true }\n"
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
        "      Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop\n"
        "      Remove-Item -LiteralPath $oldTmp -Force -ErrorAction SilentlyContinue\n"
        "      $moved = $true\n"
        "      break\n"
        "    } catch {\n"
        "      Start-Sleep -Milliseconds 300\n"
        "    }\n"
        "  }\n"
        "}\n"
        "if ($moved) {\n"
        "  Write-UpdLog 'Binary replaced successfully.'\n"
        "  Unblock-File -LiteralPath $dst -ErrorAction SilentlyContinue\n"
        "  foreach ($cp in $syncList) {\n"
        "    try {\n"
        "      Copy-Item -LiteralPath $dst -Destination $cp -Force -ErrorAction Stop\n"
        "      Unblock-File -LiteralPath $cp -ErrorAction SilentlyContinue\n"
        "      Write-UpdLog \"Synced copy: $cp\"\n"
        "    } catch { Write-UpdLog \"Skip sync $cp : $_\" }\n"
        "  }\n"
        "  $wd = Split-Path -Parent $dst\n"
        "  try {\n"
        "    $wsh = New-Object -ComObject WScript.Shell\n"
        "    $deskLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'DePatch.lnk'\n"
        "    $startLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'DePatch.lnk'\n"
        "    $lnks = @($deskLnk)\n"
        "    if (Test-Path -LiteralPath $startLnk) { $lnks += $startLnk }\n"
        "    foreach ($lnk in $lnks) {\n"
        "      $sc = $wsh.CreateShortcut($lnk)\n"
        "      $sc.TargetPath = $dst\n"
        "      $sc.WorkingDirectory = $wd\n"
        "      $sc.IconLocation = \"$dst,0\"\n"
        "      $sc.Description = 'DePatch — Google Antigravity'\n"
        "      $sc.Save()\n"
        "    }\n"
        "    Write-UpdLog 'Desktop shortcuts refreshed.'\n"
        "  } catch { Write-UpdLog \"Shortcut update warning: $_\" }\n"
        "  $env:DEPATCH_RELAUNCH = '1'\n"
        "  try {\n"
        "    Start-Process -FilePath $dst -WorkingDirectory $wd -ErrorAction Stop\n"
        "    Write-UpdLog \"Relaunched: $dst\"\n"
        "  } catch {\n"
        "    Write-UpdLog \"Start-Process failed: $_\"\n"
        "    try { Start-Process -FilePath 'explorer.exe' -ArgumentList \"`\"$dst`\"\" } catch {}\n"
        "  }\n"
        "} else {\n"
        "  Write-UpdLog 'ERROR: failed to replace binary after retries.'\n"
        "}\n"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    env = os.environ.copy()
    env["DEPATCH_UPD_SRC"] = src_path
    env["DEPATCH_UPD_DST"] = dst_path
    env["DEPATCH_UPD_PIDS"] = ",".join(pids)
    env["DEPATCH_UPD_SYNC"] = "|".join(sync_copies)
    env["DEPATCH_UPD_LOG"] = log_path

    # ВАЖНО: НЕ использовать DETACHED_PROCESS с powershell.exe — он молча завершает PowerShell 5.1 без выполнения!
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    )
    subprocess.Popen(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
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
    """Безопасно распаковывает архив релиза GitHub поверх каталога исходников (с защитой от zip-slip)."""
    skip_top = {".git", ".venv", ".venv-build", "__pycache__", ".idea", ".vscode"}
    with tempfile.TemporaryDirectory(prefix="depatch_src_upd_") as tmp_dir:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                norm = os.path.normpath(member.filename).replace("\\", "/")
                if norm.startswith("..") or os.path.isabs(norm) or "/../" in f"/{norm}/":
                    raise ValueError(f"Небезопасный путь в архиве обновления: {member.filename}")
            zf.extractall(tmp_dir)

        entries = [os.path.join(tmp_dir, e) for e in os.listdir(tmp_dir)]
        dirs = [e for e in entries if os.path.isdir(e)]
        src_root = dirs[0] if len(dirs) == 1 else tmp_dir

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
            for fname in filenames:
                src_f = os.path.join(root, fname)
                dst_f = os.path.join(dst_dir, fname)
                shutil.copy2(src_f, dst_f)
                if os.name == "posix" and (fname.endswith(".sh") or fname.endswith(".command")):
                    try:
                        os.chmod(dst_f, 0o755)
                    except OSError:
                        pass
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
    env = os.environ.copy()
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
    if _parse_version(tag) <= _parse_version(VERSION):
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
        target_exe = os.path.abspath(sys.executable)
        asset, sums_url = select_release_asset(rel)
        if not asset or not asset.get("url"):
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": "В релизе GitHub не найден бинарник для текущей платформы.",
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
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": f"Не удалось скачать {asset_name}: {e}",
            }

        if size_bytes < 512 * 1024:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": "Скачанный файл обновления повреждён или неполный.",
            }

        if sums_url:
            _notify("Проверка контрольной суммы SHA-256...")
            expected_sha = _fetch_expected_sha256(sums_url, asset_name, timeout=10)
            if expected_sha and actual_sha != expected_sha:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                return {
                    "ok": False,
                    "updated": False,
                    "restart_required": False,
                    "message": "Контрольная сумма SHA-256 не совпала — обновление отменено.",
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
                _spawn_windows_self_replace(tmp_path, target_exe)
            else:
                os.chmod(tmp_path, 0o755)
                os.replace(tmp_path, target_exe)
                if sys.platform == "darwin":
                    subprocess.run(["xattr", "-d", "com.apple.quarantine", target_exe], capture_output=True, timeout=5)
                sync_desktop_shortcuts(target_exe, create_if_missing=False, sync_copies=False)
                env = os.environ.copy()
                env["DEPATCH_RELAUNCH"] = "1"
                subprocess.Popen(
                    [target_exe],
                    cwd=os.path.dirname(target_exe),
                    env=env,
                    start_new_session=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except Exception as e:
            return {
                "ok": False,
                "updated": False,
                "restart_required": False,
                "message": f"Ошибка установки обновления: {e}",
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
            st = subprocess.run(["git", "-C", project_root, "status", "--porcelain"], capture_output=True, text=True, timeout=10)
            if st.returncode == 0 and st.stdout.strip():
                return {
                    "ok": False,
                    "updated": False,
                    "restart_required": False,
                    "message": "В локальном Git-репозитории есть незакоммиченные правки — выполните git pull вручную.",
                }
            pull = subprocess.run(["git", "-C", project_root, "pull", "--ff-only"], capture_output=True, text=True, timeout=30)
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
        return {
            "ok": False,
            "updated": False,
            "restart_required": False,
            "message": f"Не удалось обновить файлы с GitHub: {e}",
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

    print()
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
