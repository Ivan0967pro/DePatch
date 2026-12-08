import hashlib
import os
import shutil
import stat
import subprocess
import sys
import time

try:
    import pwd
except ImportError:
    pwd = None


def file_hash(path):
    """Возвращает SHA-256 файла или None при ошибке."""
    try:
        h = hashlib.sha256()
        buf = bytearray(1024 * 1024)
        mv = memoryview(buf)
        with open(path, "rb") as f:
            while True:
                n = f.readinto(buf)
                if not n:
                    break
                h.update(mv[:n])
        return h.hexdigest()
    except Exception:
        return None


def file_size(path):
    try:
        return os.path.getsize(path)
    except Exception:
        return 0


def format_bytes(size_bytes):
    size_bytes = max(0, int(size_bytes or 0))
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / 1024 / 1024:.1f} MB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes} B"


def _get_posix_invoking_ids():
    """Возвращает (uid, gid, home_dir) исходного пользователя при запуске через sudo или pkexec на POSIX."""
    if os.name != "posix":
        return None, None, ""

    for uid_var in ("SUDO_UID", "PKEXEC_UID"):
        raw_uid = os.environ.get(uid_var)
        if raw_uid:
            try:
                uid = int(raw_uid)
                if uid > 0:
                    raw_gid = os.environ.get("SUDO_GID") if uid_var == "SUDO_UID" else None
                    gid = int(raw_gid) if (raw_gid and raw_gid.isdigit()) else None
                    home = ""
                    if pwd is not None:
                        try:
                            pw = pwd.getpwuid(uid)
                            if gid is None:
                                gid = pw.pw_gid
                            home = pw.pw_dir or ""
                        except Exception:
                            pass
                    if gid is None:
                        gid = uid
                    return uid, gid, home
            except ValueError:
                pass

    for user_var in ("SUDO_USER", "DOAS_USER"):
        sudo_user = os.environ.get(user_var)
        if sudo_user and sudo_user != "root" and pwd is not None:
            try:
                pw = pwd.getpwnam(sudo_user)
                return pw.pw_uid, pw.pw_gid, pw.pw_dir or ""
            except Exception:
                pass

    depatch_home = (os.environ.get("DEPATCH_USER_HOME") or "").strip()
    if depatch_home and depatch_home.startswith("/"):
        try:
            st = os.stat(depatch_home)
            if st.st_uid > 0:
                return st.st_uid, st.st_gid, depatch_home
        except OSError:
            pass
        return None, None, depatch_home

    return None, None, ""


def get_posix_invoking_user_home():
    """Returns the invoking user's home on POSIX, even when running via sudo or pkexec."""
    if os.name != "posix":
        return ""

    _uid, _gid, home = _get_posix_invoking_ids()
    if home:
        return home

    env_home = os.environ.get("HOME")
    if env_home:
        return env_home

    return os.path.expanduser("~")


def _is_within_dir(target_path, parent_dir):
    if not target_path or not parent_dir:
        return False
    try:
        t_real = os.path.abspath(target_path)
        p_real = os.path.abspath(parent_dir)
        return os.path.commonpath([t_real, p_real]) == p_real
    except ValueError:
        return False


def fix_posix_permissions(path):
    """Восстанавливает владельца пользовательских файлов/папок при запуске через sudo/pkexec (без внешних процессов и без изменения системных /usr, /opt, /etc)."""
    if os.name != "posix" or not path or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return

    uid, gid, user_home = _get_posix_invoking_ids()
    if uid is None or gid is None:
        return

    # Меняем владельца только внутри домашнего каталога пользователя (например, ~/.depatch, ~/.local/bin, ~/.gemini, ~/Applications),
    # не передавая системные каталоги (/usr/share, /opt, /etc/hosts) непривилегированному пользователю.
    if not user_home or not _is_within_dir(path, user_home):
        return

    lchown = getattr(os, "lchown", os.chown)
    try:
        lst = os.lstat(path)
        if lst.st_uid != uid or lst.st_gid != gid:
            lchown(path, uid, gid)
        if stat.S_ISDIR(lst.st_mode) and not stat.S_ISLNK(lst.st_mode):
            for root, dirs, files in os.walk(path, followlinks=False):
                for name in dirs + files:
                    fp = os.path.join(root, name)
                    try:
                        st = os.lstat(fp)
                        if st.st_uid != uid or st.st_gid != gid:
                            lchown(fp, uid, gid)
                    except OSError:
                        pass
    except OSError:
        pass


def backup_json_file(path):
    if not path or not os.path.exists(path):
        return ""

    base = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    backup_path = base
    counter = 1
    while os.path.exists(backup_path):
        counter += 1
        backup_path = f"{base}-{counter}"

    shutil.copy2(path, backup_path)
    fix_posix_permissions(backup_path)
    return backup_path


def find_app_bundle(path):
    """Поднимается вверх от path до первой директории, оканчивающейся на .app.

    Используется только на macOS, чтобы определить корень .app-бандла
    для переподписи после модификации main.js или вложенного бинаря.
    """
    if not path:
        return ""
    p = os.path.realpath(path) if os.path.exists(path) else os.path.abspath(path)
    while p and p != os.path.dirname(p):
        if p.lower().endswith(".app") and (os.path.isdir(p) or not os.path.exists(p)):
            return p
        p = os.path.dirname(p)
    return ""


def remove_macos_immutable_flags(path):
    """Снимает флаги uchg/schg с файла или директории на macOS.

    На macOS файлы внутри .app-бандлов могут иметь флаги immutable,
    которые блокируют запись даже для root. Вызывать перед попыткой
    записи в .app-бандл.
    """
    if sys.platform != "darwin" or not path:
        return True

    ok_flag = False
    for args in (
        ["/usr/bin/chflags", "-R", "nouchg,noschg", path],
        ["/usr/bin/chflags", "-R", "nouchg", path],
        ["/usr/bin/chflags", "nouchg", path],
    ):
        try:
            res = subprocess.run(
                args,
                check=False,
                capture_output=True,
                timeout=30,
            )
            if res.returncode == 0:
                ok_flag = True
                break
        except FileNotFoundError:
            break
        except Exception:
            pass
    return ok_flag


def ensure_macos_writable(path):
    """Снимает immutable-флаги и quarantine с файла и его .app-бандла на macOS."""
    if sys.platform != "darwin" or not path:
        return

    try:
        if os.path.isfile(path) or os.path.isdir(path):
            remove_macos_immutable_flags(path)
    except Exception:
        pass

    try:
        app_path = find_app_bundle(path)
        if app_path and os.path.normcase(app_path) != os.path.normcase(os.path.abspath(path)):
            remove_macos_immutable_flags(app_path)
            remove_macos_quarantine(app_path)
    except Exception:
        pass


def remove_macos_quarantine(path):
    """Снимает атрибут com.apple.quarantine с файла или .app-бандла."""
    if sys.platform != "darwin" or not path:
        return
    try:
        subprocess.run(
            ["/usr/bin/xattr", "-dr", "com.apple.quarantine", path],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except FileNotFoundError:
        pass
    except Exception:
        pass


def _clear_macos_detritus(path):
    """Очищает расширенные атрибуты (FinderInfo / ResourceFork), мешающие codesign на macOS."""
    if sys.platform != "darwin" or not path:
        return
    try:
        subprocess.run(
            ["/usr/bin/xattr", "-cr", path],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except Exception:
        pass


def verify_macos_codesign(path, deep=False):
    """Проверяет целостность подписи Mach-O бинаря или .app-бандла через `codesign --verify`."""
    if sys.platform != "darwin" or not path:
        return True
    cmd = ["/usr/bin/codesign", "--verify"]
    if deep:
        cmd.append("--deep")
    cmd.append(path)
    try:
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=60 if deep else 30)
        if res.returncode != 0:
            stderr = (res.stderr or "").strip()
            if stderr:
                from patcher.utils.console import warn
                warn(f"codesign --verify ({os.path.basename(path)}): {stderr}")
            return False
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False


def resign_macos_bundle(main_js_path):
    """Переподписывает .app ad-hoc подписью после изменения файлов внутри бандла.

    Возвращает True при успехе (или если платформа не macOS / путь вне .app), False при ошибке codesign.
    ВАЖНО: при патче вложенного Mach-O бинаря сначала вызывайте resign_macos_binary(path),
    и только затем resign_macos_bundle(path), чтобы не нарушить внешнюю печать CodeResources!
    """
    if sys.platform != "darwin":
        return True

    from patcher.utils.console import info, ok, warn

    app_path = find_app_bundle(main_js_path)
    if not app_path:
        # Файл лежит не внутри .app (например, portable-копия или CLI) — пропускаем
        return True

    info(f"Переподпись {os.path.basename(app_path)} (ad-hoc)...")
    cmd = ["/usr/bin/codesign", "--force", "--deep", "--sign", "-", app_path]
    for attempt in range(2):
        try:
            subprocess.run(
                cmd,
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if not verify_macos_codesign(app_path, deep=True):
                if attempt == 0:
                    _clear_macos_detritus(app_path)
                    continue
                warn(f"Проверка подписи codesign --verify не пройдена для {os.path.basename(app_path)}")
                return False
            ok("Ad-hoc подпись применена")
            remove_macos_quarantine(app_path)
            return True
        except FileNotFoundError:
            warn("codesign не найден — установите Xcode Command Line Tools")
            return False
        except subprocess.TimeoutExpired:
            warn(f"Превышено время ожидания codesign для {os.path.basename(app_path)}")
            return False
        except subprocess.CalledProcessError as e:
            if attempt == 0:
                _clear_macos_detritus(app_path)
                continue
            stderr = (e.stderr or "").strip()
            warn(f"Ошибка codesign: {stderr}")
            return False
        except OSError as e:
            warn(f"Ошибка запуска codesign: {e}")
            return False
    return False


def resign_macos_binary(path):
    """Переподписывает Mach-O (включая fat/universal2) бинарь ad-hoc подписью после его модификации.

    На Apple Silicon macOS немедленно SIGKILL-ит процесс, если code signature не совпадает с содержимым.
    Возвращает True при успехе (или вне macOS), False при сбое/таймауте codesign.
    """
    if sys.platform != "darwin":
        return True
    if not path:
        return False

    from patcher.utils.console import info, ok, warn

    real = os.path.realpath(path)
    info(f"Переподпись {os.path.basename(real)} (ad-hoc)...")
    cmd = ["/usr/bin/codesign", "--force", "--sign", "-", real]
    for attempt in range(2):
        try:
            subprocess.run(
                cmd,
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if not verify_macos_codesign(real, deep=False):
                if attempt == 0:
                    _clear_macos_detritus(real)
                    continue
                warn(f"Проверка подписи codesign --verify не пройдена для {os.path.basename(real)}")
                return False
            ok("Ad-hoc подпись применена")
            remove_macos_quarantine(real)
            return True
        except FileNotFoundError:
            warn("codesign не найден — установите Xcode Command Line Tools")
            return False
        except subprocess.TimeoutExpired:
            warn(f"Превышено время ожидания codesign для {os.path.basename(real)}")
            return False
        except subprocess.CalledProcessError as e:
            if attempt == 0:
                _clear_macos_detritus(real)
                continue
            warn(f"Ошибка codesign: {(e.stderr or '').strip()}")
            return False
        except OSError as e:
            warn(f"Ошибка запуска codesign: {e}")
            return False
    return False
