"""Умная диагностика, отслеживание этапов запуска/входа Antigravity и экспорт отчётов."""

import ctypes
import glob
import os
import platform
import re
import subprocess
import sys
import time

from patcher.constants import APP_NAME, VERSION
from patcher.core.engine import (
    check_network_diagnostics,
    discover_all,
    get_protected_targets,
    get_state_dir,
    load_config,
)
from patcher.core.guard import (
    append_guard_log,
    get_autostart_status,
    read_guard_logs,
)
from patcher.utils.admin import is_admin
from patcher.utils.file import fix_posix_permissions, get_posix_invoking_user_home


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_SECRET_KV_RE = re.compile(
    r"(?i)((?:bearer\s+|ya29\.|AIza|#t=|[?&](?:token|access_token|refresh_token|id_token|code|key|auth)=|"
    r"(?:access_token|refresh_token|id_token|authorization|cookie|x-goog-api-key)\s*[:=]\s*[\"']?))"
    r"[A-Za-z0-9._\-/+=]{6,}"
)
_CONV_ID_RE = re.compile(r"(?i)(conversationId=)[0-9a-f-]{8,}")
_WIN_USER_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s\"']+)")
_MAC_USER_RE = re.compile(r"(/Users/)([^/\s\"']+)")
_LINUX_USER_RE = re.compile(r"(/home/)([^/\s\"']+)")

_ALLOWED_PATH_PLACEHOLDERS = {"user", "name", "username", "example", "public", "default", "<user>"}


def sanitize_text(text):
    """Удаляет из текста и логов токены, e-mail, ID переписок и имя пользователя ОС."""
    if not text:
        return ""
    out = str(text)
    out = _JWT_RE.sub("<JWT_REDACTED>", out)
    out = _SECRET_KV_RE.sub(r"\1<REDACTED>", out)
    out = _EMAIL_RE.sub("<EMAIL>", out)
    out = _CONV_ID_RE.sub(r"\1<ID>", out)

    def _mask_user(match):
        prefix, uname = match.group(1), match.group(2)
        if uname.lower() in _ALLOWED_PATH_PLACEHOLDERS:
            return match.group(0)
        return f"{prefix}<USER>"

    out = _WIN_USER_RE.sub(_mask_user, out)
    out = _MAC_USER_RE.sub(_mask_user, out)
    out = _LINUX_USER_RE.sub(_mask_user, out)
    return out


def _real_home():
    if os.name == "posix":
        h = get_posix_invoking_user_home()
        if h:
            return h
    return os.path.expanduser("~")


def get_reports_dir():
    d = os.path.join(get_state_dir(), "reports")
    os.makedirs(d, exist_ok=True)
    fix_posix_permissions(d)
    return d


def _antigravity_config_roots():
    """Возвращает базовые каталоги данных Antigravity 2.0 и Antigravity IDE для текущей ОС."""
    home = _real_home()
    if os.name == "nt":
        appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        return {
            "ag2": os.path.join(appdata, "Antigravity"),
            "ide": os.path.join(appdata, "Antigravity IDE"),
            "gemini": os.path.join(home, ".gemini", "antigravity"),
        }
    if sys.platform == "darwin":
        app_sup = os.path.join(home, "Library", "Application Support")
        return {
            "ag2": os.path.join(app_sup, "Antigravity"),
            "ide": os.path.join(app_sup, "Antigravity IDE"),
            "gemini": os.path.join(home, ".gemini", "antigravity"),
        }
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    if os.name == "posix" and os.getuid() == 0 and os.environ.get("SUDO_USER") and xdg_cfg and xdg_cfg.startswith("/root"):
        xdg_cfg = ""
    cfg_root = xdg_cfg or os.path.join(home, ".config")
    return {
        "ag2": os.path.join(cfg_root, "Antigravity"),
        "ide": os.path.join(cfg_root, "Antigravity IDE"),
        "gemini": os.path.join(home, ".gemini", "antigravity"),
    }


def discover_antigravity_log_sources(roots=None):
    """Находит актуальные файлы логов Antigravity 2.0, Antigravity IDE и DePatch."""
    r = roots or _antigravity_config_roots()
    ag2_logs = os.path.join(r["ag2"], "logs")
    ide_logs_root = os.path.join(r["ide"], "logs")
    crashes_dir = os.path.join(r["gemini"], "crashes")

    sources = {
        "ag2_main": "",
        "ag2_ls": "",
        "ide_session_dir": "",
        "ide_auth": "",
        "ide_cloudcode": "",
        "ide_main": "",
        "ide_network": "",
        "crashes_dir": crashes_dir if os.path.isdir(crashes_dir) else "",
        "guard_log": os.path.join(get_state_dir(), "guard.log"),
    }

    ag2_main = os.path.join(ag2_logs, "main.log")
    if os.path.isfile(ag2_main):
        sources["ag2_main"] = ag2_main

    ag2_ls = os.path.join(ag2_logs, "language_server.log")
    if os.path.isfile(ag2_ls):
        sources["ag2_ls"] = ag2_ls

    if os.path.isdir(ide_logs_root):
        try:
            subdirs = [
                os.path.join(ide_logs_root, name)
                for name in os.listdir(ide_logs_root)
                if os.path.isdir(os.path.join(ide_logs_root, name))
            ]
            subdirs.sort(key=lambda p: (os.path.basename(p), os.path.getmtime(p)))
            if subdirs:
                latest = subdirs[-1]
                sources["ide_session_dir"] = latest
                for key, fname in (
                    ("ide_auth", "auth.log"),
                    ("ide_cloudcode", "cloudcode.log"),
                    ("ide_main", "main.log"),
                    ("ide_network", "network-shared.log"),
                ):
                    fpath = os.path.join(latest, fname)
                    if os.path.isfile(fpath):
                        sources[key] = fpath
        except OSError:
            pass

    return sources


def _read_tail_lines(path, max_lines=600, max_bytes=262144):
    """Быстро читает последние строки лог-файла без загрузки гигабайтных файлов в память."""
    if not path or not os.path.isfile(path):
        return []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                raw = f.read()
                nl = raw.find(b"\n")
                if nl != -1:
                    raw = raw[nl + 1:]
            else:
                raw = f.read()
        lines = raw.decode("utf-8", errors="replace").splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def _extract_timestamp(line):
    m = re.search(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", line)
    return m.group(1) if m else ""


def _slice_last_ag2_session(lines):
    """Выделяет строки последнего запуска Antigravity 2.0 (от последнего `Starting app`)."""
    last_idx = -1
    for i, ln in enumerate(lines):
        if "Starting app (" in ln or "Starting app " in ln:
            last_idx = i
    if last_idx >= 0:
        return lines[max(0, last_idx - 2):]
    return lines[-120:]


def _list_running_antigravity_processes():
    """Возвращает сводку запущенных процессов Antigravity/language_server/agy без приватных аргументов."""
    keywords = ("antigravity", "language_server", "agy", "depatch")
    counts = {}
    try:
        if os.name == "nt":
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            if r.returncode == 0:
                for line in (r.stdout or "").splitlines():
                    parts = [p.strip().strip('"') for p in line.split(",")]
                    if parts and parts[0]:
                        name = parts[0]
                        low = name.lower()
                        if any(k in low for k in keywords):
                            counts[name] = counts.get(name, 0) + 1
        else:
            r = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, errors="replace", timeout=5)
            if r.returncode == 0:
                for line in (r.stdout or "").splitlines():
                    name = line.strip()
                    low = name.lower()
                    if name and any(k in low for k in keywords):
                        counts[name] = counts.get(name, 0) + 1
    except Exception:
        pass
    return counts


def _count_recent_crashes(crashes_dir, max_age_sec=86400):
    if not crashes_dir or not os.path.isdir(crashes_dir):
        return 0
    now = time.time()
    count = 0
    crash_exts = (".dmp", ".crash", ".ips", ".log", ".txt")
    try:
        for root, _dirs, files in os.walk(crashes_dir):
            for fname in files:
                if not fname.lower().endswith(crash_exts):
                    continue
                p = os.path.join(root, fname)
                try:
                    if os.path.getsize(p) > 0 and (now - os.path.getmtime(p)) <= max_age_sec:
                        count += 1
                except OSError:
                    pass
    except OSError:
        pass
    return count


_GLOG_BENIGN_INFO_RE = re.compile(r"^ERROR:\s*logging before (?:google|flag)\.Init:\s*I\d{4}\b")


def _is_benign_glog_info(line):
    return bool(_GLOG_BENIGN_INFO_RE.match(line.strip()))


def _parse_ag2_stages(session_lines, ls_lines):
    """Разбирает этапы запуска и инициализации входа Antigravity 2.0."""
    stages = [
        {"id": "ag2_start", "label": "Запуск Antigravity 2.0", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_ls_spawn", "label": "Старт language_server", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_hub_port", "label": "Поднятие локального Hub-сервера", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_auth_bootstrap", "label": "Инициализация окна входа (AuthBootstrap)", "status": "pending", "time": "", "detail": ""},
        {"id": "ag2_updater", "label": "Фоновая проверка обновлений", "status": "pending", "time": "", "detail": ""},
    ]
    by_id = {s["id"]: s for s in stages}
    errors = []

    for raw in session_lines:
        ln = sanitize_text(raw)
        low = ln.lower()
        ts = _extract_timestamp(ln)

        if "starting app (" in low or "starting app " in low:
            m = re.search(r"Starting app\s*\(([^)]+)\)", ln)
            by_id["ag2_start"].update(status="ok", time=ts, detail=m.group(1) if m else "запущен")
        elif "spawning:" in low and "language_server" in low:
            by_id["ag2_ls_spawn"].update(status="ok", time=ts, detail="language_server запущен")
        elif "port changed! reloading all windows" in low or ("reloading all windows" in low and "127.0.0.1" in low):
            by_id["ag2_hub_port"].update(status="ok", time=ts, detail="локальный Hub отвечает")
        elif "[authbootstrap]" in low:
            if "[error]" in low or "fail" in low:
                by_id["ag2_auth_bootstrap"].update(status="error", time=ts, detail=ln[-140:])
            else:
                by_id["ag2_auth_bootstrap"].update(status="ok", time=ts, detail="Hub URL загружен")
        elif "[autoupdater]" in low:
            if "[error]" in low or "failed" in low:
                by_id["ag2_updater"].update(status="warn", time=ts, detail=ln[-120:])
            else:
                by_id["ag2_updater"].update(status="ok", time=ts, detail="активен")

        if "[error]" in low or "fatal" in low or "panic:" in low or "exited with code" in low:
            cleaned = ln.strip()
            if cleaned and not cleaned.endswith("[error]"):
                errors.append(f"[AG2 main.log] {cleaned[:260]}")

    for raw in ls_lines[-150:]:
        ln = sanitize_text(raw).strip()
        if not ln or _is_benign_glog_info(ln):
            continue
        low = ln.lower()
        if any(k in low for k in ("error", "fatal", "panic", "user location", "not supported", "3501", "valid license", "no such host", "unauthenticated", "permission denied", "http 400", "http 401", "http 403", "http 500", "status=400", "status=401", "status=403", "status=500")):
            errors.append(f"[AG2 language_server.log] {ln[:260]}")

    if by_id["ag2_start"]["status"] == "ok" and by_id["ag2_ls_spawn"]["status"] == "pending":
        by_id["ag2_ls_spawn"].update(status="error", detail="language_server не зафиксирован после старта")
    if by_id["ag2_ls_spawn"]["status"] == "ok" and by_id["ag2_hub_port"]["status"] == "pending" and by_id["ag2_auth_bootstrap"]["status"] == "pending":
        by_id["ag2_hub_port"].update(status="warn", detail="Hub-порт не подтверждён в логе текущей сессии")

    return stages, errors


def _parse_ide_stages(auth_lines, cloudcode_lines, main_lines, net_lines):
    """Разбирает этапы входа и CloudCode API в Antigravity IDE."""
    stages = [
        {"id": "ide_onboarding", "label": "Сервер входа (BrowserOnboarding)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_validate", "label": "Проверка OAuth / валидация входа", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_auth_signed_in", "label": "Успешная авторизация (signedIn)", "status": "pending", "time": "", "detail": ""},
        {"id": "ide_cloudcode", "label": "Запросы CloudCode API (модели / онбординг)", "status": "pending", "time": "", "detail": ""},
    ]
    by_id = {s["id"]: s for s in stages}
    errors = []

    for raw in main_lines[-120:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        if "browser onboarding server started" in low:
            by_id["ide_onboarding"].update(status="ok", time=ts, detail="локальный сервер входа запущен")
        if "[error]" in low:
            errors.append(f"[IDE main.log] {ln[:260]}")

    auth_states = []
    for raw in auth_lines[-150:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        m = re.search(r"Auth state changed to:\s*([A-Za-z0-9_-]+)", ln)
        if m:
            st_name = m.group(1)
            auth_states.append(st_name)
            if st_name.lower() == "validatinglogin":
                by_id["ide_auth_validate"].update(status="ok", time=ts, detail="validatingLogin")
            elif st_name.lower() in ("success", "signedin"):
                by_id["ide_auth_signed_in"].update(status="ok", time=ts, detail=st_name)
            elif st_name.lower() in ("error", "failed", "signedout", "unauthenticated"):
                by_id["ide_auth_signed_in"].update(status="error", time=ts, detail=st_name)
        elif "handleauthrefresh" in low:
            by_id["ide_auth_validate"].update(status="ok", time=ts, detail="OAuth token refresh")
        if "[error]" in low or "failed" in low or "user location" in low or "3501" in low:
            errors.append(f"[IDE auth.log] {ln[:260]}")

    if by_id["ide_auth_validate"]["status"] == "ok" and by_id["ide_auth_signed_in"]["status"] == "pending":
        by_id["ide_auth_signed_in"].update(status="error", detail="застрял на validatingLogin (signedIn не достигнут)")

    cc_ok_calls = []
    for raw in cloudcode_lines[-150:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        ts = _extract_timestamp(ln)
        for ep in ("loadCodeAssist", "onboardUser", "fetchAvailableModels"):
            if ep.lower() in low and ep not in cc_ok_calls:
                cc_ok_calls.append(ep)
        if any(k in low for k in ("[error]", "400", "401", "403", "500", "failed", "user location", "not supported", "3501", "valid license", "no such host")):
            errors.append(f"[IDE cloudcode.log] {ln[:260]}")
            by_id["ide_cloudcode"].update(status="error", time=ts, detail=ln[-120:])
        elif cc_ok_calls and by_id["ide_cloudcode"]["status"] != "error":
            by_id["ide_cloudcode"].update(status="ok", time=ts, detail=", ".join(cc_ok_calls))

    for raw in net_lines[-80:]:
        ln = sanitize_text(raw).strip()
        low = ln.lower()
        if "[error]" in low and "googleapis.com" in low:
            errors.append(f"[IDE network.log] {ln[:260]}")

    return stages, errors


def classify_problems(targets, network_res, ag2_stages, ide_stages, recent_errors, recent_crashes=0):
    """Классифицирует найденные сбои и формирует точные причины + рекомендации."""
    problems = []
    joined_errors = "\n".join(recent_errors).lower()

    for t in targets:
        if not t.get("found"):
            continue
        st = t.get("status")
        if st == "unknown":
            problems.append({
                "code": "SIGNATURE_UNKNOWN",
                "severity": "error",
                "title": f"{t['name']}: неизвестная сборка / сигнатура не найдена",
                "hint": "Вышла новая сборка Google Antigravity — отправьте этот отчёт разработчику для обновления сигнатуры.",
            })
        elif st == "locked":
            problems.append({
                "code": "TARGET_LOCKED",
                "severity": "warn",
                "title": f"{t['name']}: файл заблокирован запущенным процессом",
                "hint": "Закройте Antigravity или включите опцию «Закрывать процессы при блокировке файла».",
            })

    if network_res and not network_res.get("ok"):
        problems.append({
            "code": "NETWORK_OR_DNS",
            "severity": "error",
            "title": "Проблема сети или DNS до серверов Google API",
            "hint": network_res.get("message", "Проверьте DNS / VPN."),
        })

    if "user location is not supported" in joined_errors or "location is not supported" in joined_errors:
        problems.append({
            "code": "REGION_HTTP_400",
            "severity": "error",
            "title": "Сервер Google вернул отказ по региону (HTTP 400: User location is not supported)",
            "hint": "Проверьте статус компонентов в DePatch; если всё применено, смените DNS или VPN/аккаунт.",
        })

    if "#3501" in joined_errors or "do not have a valid license" in joined_errors:
        problems.append({
            "code": "LICENSE_ERROR_3501",
            "severity": "error",
            "title": "Ошибка лицензии аккаунта (#3501 / HTTP 500)",
            "hint": "Серверная ошибка на стороне аккаунта Google API — попробуйте войти под другим аккаунтом.",
        })

    if any(k in joined_errors for k in ("err_name_not_resolved", "no such host", "err_ssl_protocol_error", "err_connection_refused")):
        problems.append({
            "code": "LOG_NETWORK_ERROR",
            "severity": "warn",
            "title": "Сетевые или прокси-ошибки в логах Antigravity",
            "hint": "В логах зафиксированы разрывы DNS/SSL/соединения. Проверьте VPN, системный прокси или DNS.",
        })

    for st in ag2_stages + ide_stages:
        if st["status"] == "error":
            problems.append({
                "code": f"STAGE_FAILED_{st['id'].upper()}",
                "severity": "error",
                "title": f"Сбой этапа «{st['label']}»",
                "hint": st.get("detail") or "Проверьте фрагмент логов в отчёте.",
            })

    if recent_crashes > 0:
        problems.append({
            "code": "RECENT_CRASHES",
            "severity": "warn",
            "title": f"Найдены свежие crash-файлы Antigravity за 24ч ({recent_crashes} шт.)",
            "hint": "Если приложение падает при запуске, приложите этот отчёт — проверим совместимость бинаря.",
        })

    return problems


def analyze_antigravity_launch(roots=None, targets=None, check_network=True):
    """Выполняет полный умный анализ этапов запуска/входа Antigravity и состояния DePatch."""
    if targets is None:
        targets = discover_all()
    sources = discover_antigravity_log_sources(roots=roots)
    network_res = check_network_diagnostics(timeout=3.0) if check_network else None

    ag2_raw = _read_tail_lines(sources["ag2_main"], max_lines=500) if sources["ag2_main"] else []
    ag2_session = _slice_last_ag2_session(ag2_raw) if ag2_raw else []
    ag2_ls_raw = _read_tail_lines(sources["ag2_ls"], max_lines=200) if sources["ag2_ls"] else []
    ag2_stages, ag2_errors = _parse_ag2_stages(ag2_session, ag2_ls_raw) if (ag2_session or ag2_ls_raw) else ([], [])

    ide_auth = _read_tail_lines(sources["ide_auth"], max_lines=150) if sources["ide_auth"] else []
    ide_cc = _read_tail_lines(sources["ide_cloudcode"], max_lines=150) if sources["ide_cloudcode"] else []
    ide_main = _read_tail_lines(sources["ide_main"], max_lines=120) if sources["ide_main"] else []
    ide_net = _read_tail_lines(sources["ide_network"], max_lines=80) if sources["ide_network"] else []
    has_ide_logs = bool(ide_auth or ide_cc or ide_main)
    ide_stages, ide_errors = _parse_ide_stages(ide_auth, ide_cc, ide_main, ide_net) if has_ide_logs else ([], [])

    recent_errors = (ag2_errors + ide_errors)[-40:]
    recent_crashes = _count_recent_crashes(sources["crashes_dir"])
    problems = classify_problems(targets, network_res, ag2_stages, ide_stages, recent_errors, recent_crashes)

    if any(p["severity"] == "error" for p in problems):
        severity = "error"
    elif problems:
        severity = "warn"
    else:
        severity = "ok"

    if severity == "ok":
        summary = "Диагностика: критических проблем не обнаружено."
    elif severity == "warn":
        summary = f"Диагностика: найдено предупреждений — {len(problems)}."
    else:
        err_cnt = sum(1 for p in problems if p["severity"] == "error")
        summary = f"Диагностика: обнаружено проблем — {err_cnt} (отчёт готов к отправке)."

    return {
        "ok": severity != "error",
        "severity": severity,
        "summary": summary,
        "targets": targets,
        "network": network_res,
        "guard": get_autostart_status(),
        "protected": get_protected_targets() or [],
        "ag2_stages": ag2_stages,
        "ide_stages": ide_stages,
        "ag2_session_tail": [sanitize_text(ln) for ln in ag2_session[-25:]],
        "ide_auth_tail": [sanitize_text(ln) for ln in ide_auth[-20:]],
        "ide_cloudcode_tail": [sanitize_text(ln) for ln in ide_cc[-20:]],
        "recent_errors": recent_errors,
        "recent_crashes": recent_crashes,
        "problems": problems,
        "running_processes": _list_running_antigravity_processes(),
        "sources": {k: sanitize_text(v) for k, v in sources.items() if v},
        "guard_logs": [sanitize_text(ln) for ln in read_guard_logs(limit=35)],
    }


def build_diagnostic_report(analysis=None, trigger_reason="", extra_notes=None):
    """Формирует компактный, очищенный от приватных данных отчёт для разработчика / ИИ."""
    if analysis is None:
        analysis = analyze_antigravity_launch()

    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"=== DePatch Smart Diagnostic Report (v{VERSION}) ===",
        f"Время: {ts}",
        f"ОС: {platform.system()} {platform.release()} ({platform.machine()}) | Python {platform.python_version()} | Admin: {'да' if is_admin() else 'нет'}",
    ]
    if trigger_reason:
        lines.append(f"Повод отчёта: {sanitize_text(trigger_reason)}")
    lines.append(f"Итог: {analysis['summary']}")
    lines.append("")

    # 1. Проблемы
    lines.append("--- 1. ОБНАРУЖЕННЫЕ ПРОБЛЕМЫ ---")
    if analysis["problems"]:
        for p in analysis["problems"]:
            tag = "ERR" if p["severity"] == "error" else "WARN"
            lines.append(f"  [{tag}] ({p['code']}) {p['title']}")
            if p.get("hint"):
                lines.append(f"        -> {p['hint']}")
    else:
        lines.append("  Проблем не выявлено.")
    lines.append("")

    # 2. Состояние компонентов
    lines.append("--- 2. КОМПОНЕНТЫ ANTIGRAVITY ---")
    protected = set(analysis.get("protected") or [])
    for t in analysis.get("targets") or []:
        prot = "Guard:ON" if t["id"] in protected else "Guard:OFF"
        ver = f" v{t['version']}" if t.get("version") else ""
        bak = "bak:да" if t.get("has_backup") else "bak:нет"
        path_clean = sanitize_text(t.get("path") or "—")
        lines.append(f"  - {t['name']}{ver}: status={t['status']} | {t.get('size_human', '—')} | {bak} | {prot}")
        if t.get("found"):
            lines.append(f"    path: {path_clean}")
            if t.get("gate"):
                lines.append(f"    gate: {t['gate']}")
    g = analysis.get("guard") or {}
    lines.append(f"  Update Guard: enabled={g.get('enabled')} ({g.get('method', '—')})")
    procs = analysis.get("running_processes") or {}
    if procs:
        proc_str = ", ".join(f"{k} x{v}" for k, v in sorted(procs.items()))
        lines.append(f"  Активные процессы: {proc_str}")
    lines.append("")

    # 3. Этапы запуска и входа Antigravity
    lines.append("--- 3. ЭТАПЫ ЗАПУСКА И ВХОДА ANTIGRAVITY ---")
    st_icon = {"ok": "OK", "warn": "WARN", "error": "ERR", "pending": "--"}
    if analysis.get("ag2_stages"):
        lines.append("  [Antigravity 2.0]")
        for s in analysis["ag2_stages"]:
            t_part = f" ({s['time']})" if s.get("time") else ""
            d_part = f" — {s['detail']}" if s.get("detail") else ""
            lines.append(f"    [{st_icon.get(s['status'], '--')}] {s['label']}{t_part}{d_part}")
    else:
        lines.append("  [Antigravity 2.0] логи не найдены.")

    if analysis.get("ide_stages"):
        lines.append("  [Antigravity IDE]")
        for s in analysis["ide_stages"]:
            t_part = f" ({s['time']})" if s.get("time") else ""
            d_part = f" — {s['detail']}" if s.get("detail") else ""
            lines.append(f"    [{st_icon.get(s['status'], '--')}] {s['label']}{t_part}{d_part}")
    lines.append("")

    # 4. Сеть и DNS
    net = analysis.get("network")
    if net:
        lines.append("--- 4. ДИАГНОСТИКА СЕТИ (DNS / TCP:443) ---")
        lines.append(f"  {net.get('message', '')}")
        for d in net.get("details") or []:
            lines.append(f"    · {d}")
        lines.append("")

    # 5. Ошибки из логов Antigravity
    if analysis.get("recent_errors"):
        lines.append("--- 5. ПОСЛЕДНИЕ ОШИБКИ В ЛОГАХ ANTIGRAVITY ---")
        for err_ln in analysis["recent_errors"][-20:]:
            lines.append(f"  {err_ln}")
        lines.append("")

    # 6. Хвост последней сессии
    if analysis.get("ag2_session_tail"):
        lines.append("--- 6. ХВОСТ ПОСЛЕДНЕГО ЗАПУСКА ANTIGRAVITY 2.0 (main.log) ---")
        for ln in analysis["ag2_session_tail"][-18:]:
            lines.append(f"  {ln}")
        lines.append("")

    if analysis.get("ide_auth_tail") or analysis.get("ide_cloudcode_tail"):
        lines.append("--- 7. ХВОСТ ЛОГОВ ANTIGRAVITY IDE (auth / cloudcode) ---")
        for ln in (analysis.get("ide_auth_tail") or [])[-10:]:
            lines.append(f"  [auth] {ln}")
        for ln in (analysis.get("ide_cloudcode_tail") or [])[-10:]:
            lines.append(f"  [cloudcode] {ln}")
        lines.append("")

    # 8. Журнал DePatch
    lines.append("--- 8. ЖУРНАЛ DEPATCH (~/.depatch/guard.log) ---")
    for ln in (analysis.get("guard_logs") or [])[-20:]:
        lines.append(f"  {ln}")

    if extra_notes:
        lines.append("")
        lines.append("--- ДОПОЛНИТЕЛЬНЫЙ КОНТЕКСТ ---")
        for note in extra_notes:
            lines.append(f"  {sanitize_text(note)}")

    lines.append("")
    lines.append("=== Конец отчёта (токены, e-mail и имя пользователя автоматически скрыты) ===")
    return sanitize_text("\n".join(lines)) + "\n"


def _copy_windows_clipboard(text):
    """Копирует Unicode-текст в буфер обмена Windows через Win32 API (CF_UNICODETEXT)."""
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_bool
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_bool
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_bool

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_bool
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p

    data = (text + "\x00").encode("utf-16-le")
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        return False

    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        return False
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(hmem)

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.03)
    if not opened:
        kernel32.GlobalFree(hmem)
        return False

    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            return False
        return True
    finally:
        user32.CloseClipboard()


def copy_to_clipboard(text, tk_root=None):
    """Кроссплатформенное копирование текста в системный буфер обмена."""
    if not text:
        return False

    if os.name == "nt":
        try:
            if _copy_windows_clipboard(text):
                return True
        except Exception:
            pass

    if tk_root is not None:
        try:
            tk_root.clipboard_clear()
            tk_root.clipboard_append(text)
            tk_root.update_idletasks()
            return True
        except Exception:
            pass

    cmds = []
    if sys.platform == "darwin":
        cmds = [["pbcopy"]]
    elif os.name == "posix":
        if os.environ.get("WAYLAND_DISPLAY"):
            cmds.append(["wl-copy"])
        cmds.extend([["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]])

    for cmd in cmds:
        try:
            p = subprocess.run(cmd, input=text.encode("utf-8"), capture_output=True, timeout=5)
            if p.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _rotate_old_reports(reports_dir, keep=15):
    try:
        files = sorted(glob.glob(os.path.join(reports_dir, "depatch_report_*.txt")))
        for old in files[:-keep]:
            try:
                os.remove(old)
            except OSError:
                pass
    except OSError:
        pass


def export_diagnostic_report(
    analysis=None,
    trigger_reason="",
    extra_notes=None,
    copy_clipboard=True,
    tk_root=None,
):
    """Собирает умный отчёт, сохраняет его в ~/.depatch/reports/ и копирует в буфер обмена."""
    if analysis is None:
        analysis = analyze_antigravity_launch()
    report_text = build_diagnostic_report(analysis=analysis, trigger_reason=trigger_reason, extra_notes=extra_notes)

    reports_dir = get_reports_dir()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(reports_dir, f"depatch_report_{stamp}.txt")
    saved = False
    try:
        with open(report_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(report_text)
        fix_posix_permissions(report_path)
        _rotate_old_reports(reports_dir, keep=15)
        saved = True
    except OSError:
        report_path = ""

    copied = copy_to_clipboard(report_text, tk_root=tk_root) if copy_clipboard else False

    where = []
    if copied:
        where.append("скопирован в буфер обмена")
    if saved:
        where.append(f"сохранён в {os.path.basename(report_path)}")
    suffix = " и ".join(where) if where else "сформирован"

    append_guard_log(f"[Диагностика] {analysis['summary']} Отчёт {suffix}.")
    return {
        "ok": True,
        "analysis": analysis,
        "report_text": report_text,
        "report_path": report_path,
        "saved": saved,
        "copied": copied,
        "message": f"{analysis['summary']} Отчёт {suffix}.",
    }


def classify_live_log_line(source_name, raw_line):
    """Анализирует новую строку живого лога Antigravity и возвращает событие этапа или ошибки."""
    ln = sanitize_text(raw_line).strip()
    if not ln or _is_benign_glog_info(ln):
        return None
    low = ln.lower()

    # Этапы входа / запуска
    stage_rules = [
        ("Starting app (", "stage", "Старт Antigravity 2.0"),
        ("Spawning:", "stage", "Запуск language_server"),
        ("Port changed! Reloading all windows", "stage", "Локальный Hub-сервер поднят"),
        ("[AuthBootstrap]", "stage", "Инициализация окна входа (AuthBootstrap)"),
        ("Browser onboarding server started", "stage", "Запущен сервер входа IDE"),
        ("Auth state changed to: validatingLogin", "stage", "Проверка авторизации (validatingLogin)"),
        ("Auth state changed to: signedIn", "stage", "Вход выполнен успешно (signedIn)"),
        ("Auth state changed to: success", "stage", "Авторизация подтверждена (success)"),
        ("v1internal:loadCodeAssist", "stage", "CloudCode: loadCodeAssist"),
        ("v1internal:onboardUser", "stage", "CloudCode: onboardUser"),
        ("v1internal:fetchAvailableModels", "stage", "CloudCode: получены доступные модели"),
    ]
    for needle, kind, title in stage_rules:
        if needle.lower() in low:
            if "[error]" in low or "fail" in low:
                return {"kind": "error", "source": source_name, "title": f"Сбой: {title}", "line": ln[:240]}
            return {"kind": kind, "source": source_name, "title": title, "line": ln[:240]}

    # Ошибки, требующие авто-сбора отчёта
    error_needles = (
        "user location is not supported",
        "do not have a valid license",
        "#3501",
        "no such host",
        "err_name_not_resolved",
        "err_connection_refused",
        "err_ssl_protocol_error",
        "unauthenticated",
        "exited with code",
        "panic:",
        "fatal",
    )
    if any(k in low for k in error_needles) or ("[error]" in low and "onecollector" not in low and not ln.endswith("[error]")):
        return {"kind": "error", "source": source_name, "title": "Ошибка Antigravity", "line": ln[:240]}

    return None


def watch_antigravity_session(
    on_event=None,
    on_error_report=None,
    stop_event=None,
    duration_sec=None,
    poll_interval=0.8,
    roots=None,
    tk_root=None,
):
    """В реальном времени отслеживает этапы запуска/входа Antigravity по логам.
    При обнаружении проблемы автоматически сохраняет умный отчёт и копирует его в буфер."""
    sources = discover_antigravity_log_sources(roots=roots)
    watch_map = {}
    for key, label in (
        ("ag2_main", "AG2"),
        ("ag2_ls", "LS"),
        ("ide_auth", "IDE/auth"),
        ("ide_cloudcode", "IDE/cloudcode"),
        ("ide_main", "IDE/main"),
    ):
        p = sources.get(key)
        if p and os.path.isfile(p):
            try:
                watch_map[label] = {"path": p, "offset": os.path.getsize(p)}
            except OSError:
                pass

    started = time.time()
    auto_reported = False
    events = []

    append_guard_log(
        f"[Монитор входа] Запущено отслеживание логов Antigravity ({len(watch_map)} источников)."
    )

    while True:
        if stop_event is not None and stop_event.is_set():
            break
        if duration_sec is not None and (time.time() - started) >= duration_sec:
            break

        # Подхватываем новую папку сессии IDE или впервые созданные логи
        fresh = discover_antigravity_log_sources(roots=roots)
        for key, label in (
            ("ag2_main", "AG2"),
            ("ag2_ls", "LS"),
            ("ide_auth", "IDE/auth"),
            ("ide_cloudcode", "IDE/cloudcode"),
            ("ide_main", "IDE/main"),
        ):
            p = fresh.get(key)
            if p and os.path.isfile(p):
                if label not in watch_map or watch_map[label]["path"] != p:
                    watch_map[label] = {"path": p, "offset": 0}

        for label, meta in list(watch_map.items()):
            path = meta["path"]
            try:
                size = os.path.getsize(path)
                if size < meta["offset"]:
                    meta["offset"] = 0
                if size == meta["offset"]:
                    continue
                with open(path, "rb") as f:
                    f.seek(meta["offset"])
                    chunk = f.read(size - meta["offset"])
                meta["offset"] = size
            except OSError:
                continue

            for raw_line in chunk.decode("utf-8", errors="replace").splitlines():
                ev = classify_live_log_line(label, raw_line)
                if not ev:
                    continue
                events.append(ev)
                append_guard_log(f"[Монитор · {label}] {ev['title']}")
                if on_event:
                    try:
                        on_event(ev)
                    except Exception:
                        pass
                if ev["kind"] == "error" and not auto_reported:
                    auto_reported = True
                    rep = export_diagnostic_report(
                        trigger_reason=f"Авто-перехват ошибки при запуске/входе ({label}): {ev['line'][:140]}",
                        copy_clipboard=True,
                        tk_root=tk_root,
                    )
                    if on_error_report:
                        try:
                            on_error_report(rep, ev)
                        except Exception:
                            pass

        time.sleep(poll_interval)

    append_guard_log(f"[Монитор входа] Остановлен (событий: {len(events)}).")
    return {"events": events, "auto_reported": auto_reported}
