"""Безопасный ремонт и откат DNS / файла hosts для Google Antigravity."""

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time

from patcher.utils.admin import is_admin, terminate_processes
from patcher.utils.atomic import atomic_replace_posix
from patcher.utils.file import fix_posix_permissions


def dns_backup_path(state_dir):
    return os.path.join(state_dir, "dns_backup.json")


def hosts_backup_path(state_dir):
    return os.path.join(state_dir, "hosts.depatch.bak")


def has_dns_fix_backup(state_dir):
    """Возвращает True, если сохранена резервная копия DNS или hosts для отката."""
    return os.path.isfile(dns_backup_path(state_dir)) or os.path.isfile(hosts_backup_path(state_dir))


def default_hosts_path():
    if os.name == "nt":
        sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
        return os.path.join(sysroot, "System32", "drivers", "etc", "hosts")
    return "/etc/hosts"


def flush_dns_cache():
    """Безопасно очищает системный DNS-кэш."""
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    if os.name == "nt":
        try:
            r = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=8, creationflags=no_win)
            return r.returncode == 0
        except Exception:
            return False
    if sys.platform == "darwin":
        ok_any = False
        for cmd in (["dscacheutil", "-flushcache"], ["killall", "-HUP", "mDNSResponder"]):
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=6)
                if r.returncode == 0:
                    ok_any = True
            except Exception:
                pass
        return ok_any
    for cmd in (["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"]):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=6)
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


def comment_hosts_google_overrides(hosts_path=None, backup_path=None, state_dir=""):
    """Комментирует только конфликтующие строки googleapis.com/antigravity в файле hosts (с бэкапом)."""
    hp = hosts_path or default_hosts_path()
    bp = backup_path or hosts_backup_path(state_dir)
    if not hp or not os.path.isfile(hp):
        return []

    needles = ("cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com", "antigravity.google")
    with open(hp, "r", encoding="utf-8", errors="replace") as f:
        orig_text = f.read()

    new_lines = []
    commented = []
    for raw in orig_text.splitlines(keepends=True):
        code_part = raw.split("#", 1)[0].strip()
        if code_part and any(n in code_part.lower() for n in needles):
            commented.append(" ".join(code_part.split()))
            new_lines.append("# [DePatch] " + raw)
        else:
            new_lines.append(raw)

    if not commented:
        return []

    if not os.path.isfile(bp):
        os.makedirs(os.path.dirname(bp), exist_ok=True)
        shutil.copy2(hp, bp)
        fix_posix_permissions(bp)

    with open(hp, "w", encoding="utf-8", newline="") as f:
        f.write("".join(new_lines))
    return commented


def snapshot_windows_active_dns():
    """Снимает снимок текущих DNS только для активных физических интернет-адаптеров (маршрут 0.0.0.0/0)."""
    if os.name != "nt":
        return []
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$idxs = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "| Select-Object -ExpandProperty InterfaceIndex -Unique)\n"
        "$phys = @()\n"
        "$allUp = @()\n"
        "foreach ($idx in $idxs) {\n"
        "  $ad = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue\n"
        "  if (-not $ad -or $ad.Status -ne 'Up') { continue }\n"
        "  $guid = $ad.InterfaceGuid\n"
        "  $regPath = \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$guid\"\n"
        "  $ns = ''\n"
        "  try { $ns = [string](Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction Stop).NameServer } catch {}\n"
        "  $staticList = @()\n"
        "  if ($ns.Trim()) { $staticList = @($ns -split '[,\\s]+' | Where-Object { $_.Trim() }) }\n"
        "  $cur = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue "
        "    | Select-Object -ExpandProperty ServerAddresses)\n"
        "  $desc = (\"$($ad.Name) $($ad.InterfaceDescription)\").ToLower()\n"
        "  $isVirt = ($desc -match 'wintun|wireguard|tap-windows|openvpn|xray|v2ray|sing-box|clash|amnezia|tailscale|zerotier|hyper-v|wsl|virtualbox|vmware|loopback')\n"
        "  $obj = [PSCustomObject]@{\n"
        "    index = [int]$idx\n"
        "    alias = [string]$ad.Name\n"
        "    is_dhcp = ($staticList.Count -eq 0)\n"
        "    static_servers = $staticList\n"
        "    current_servers = $cur\n"
        "  }\n"
        "  $allUp += $obj\n"
        "  if (-not $isVirt) { $phys += $obj }\n"
        "}\n"
        "$res = if ($phys.Count -gt 0) { $phys } else { $allUp }\n"
        "if ($res.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($res) -Compress }\n"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        if r.returncode != 0 or not (r.stdout or "").strip():
            return []
        parsed = json.loads(r.stdout.strip())
        if isinstance(parsed, dict):
            return [parsed]
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def _validated_ip_servers(servers, ipv4_only=False):
    out = []
    for raw in servers or ():
        s = str(raw).strip()
        if not s:
            return None
        try:
            addr = ipaddress.IPv4Address(s) if ipv4_only else ipaddress.ip_address(s)
        except ValueError:
            return None
        out.append(str(addr))
    return out or None


def apply_windows_dns(adapters, dns_servers=("1.1.1.1", "8.8.8.8")):
    """Устанавливает указанные IPv4 DNS-серверы на выбранные интерфейсы Windows."""
    if os.name != "nt" or not adapters:
        return False
    valid_servers = _validated_ip_servers(dns_servers, ipv4_only=True)
    if not valid_servers:
        return False
    servers_ps = ",".join(f"'{s}'" for s in valid_servers)
    cmds = []
    for ad in adapters:
        idx = int(ad["index"])
        cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({servers_ps}) -ErrorAction Stop")
    ps = "\n".join(cmds)
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return r.returncode == 0
    except Exception:
        return False


def restore_windows_dns(adapters):
    """Возвращает исходные DNS-настройки (DHCP или прежние статические IP) на интерфейсы Windows."""
    if os.name != "nt" or not adapters:
        return False
    cmds = []
    for ad in adapters:
        idx = int(ad["index"])
        if ad.get("is_dhcp") or not ad.get("static_servers"):
            cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses -ErrorAction SilentlyContinue")
        else:
            valid_servers = _validated_ip_servers(ad["static_servers"], ipv4_only=False)
            if not valid_servers:
                return False
            servers_ps = ",".join(f"'{s}'" for s in valid_servers)
            cmds.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({servers_ps}) -ErrorAction SilentlyContinue")
    ps = "\n".join(cmds)
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )
        return r.returncode == 0
    except Exception:
        return False


def save_dns_backup(state_dir, payload):
    bp = dns_backup_path(state_dir)
    if os.path.isfile(bp):
        return bp
    with open(bp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    fix_posix_permissions(bp)
    return bp


def repair_network_dns(
    *,
    state_dir_fn,
    check_fn,
    is_running_fn,
    mark_hotswap_fn,
    comment_hosts_fn=None,
    flush_fn=None,
    snapshot_dns_fn=None,
    apply_dns_fn=None,
    restore_dns_fn=None,
    terminate_fn=terminate_processes,
    is_admin_fn=is_admin,
    prefer_dns=("1.1.1.1", "8.8.8.8"),
    restart_ls=True,
):
    """Безопасное поэтапное исправление сбоя DNS для Google Antigravity (с бэкапом и автооткатом при неудаче)."""
    state_dir = state_dir_fn()
    comment_hosts = comment_hosts_fn or (lambda: comment_hosts_google_overrides(state_dir=state_dir))
    flush = flush_fn or flush_dns_cache
    snapshot_dns = snapshot_dns_fn or snapshot_windows_active_dns
    apply_dns = apply_dns_fn or apply_windows_dns
    restore_dns = restore_dns_fn or restore_windows_dns

    before = check_fn(timeout=3.0)
    if before.get("ok"):
        return {
            "ok": True,
            "changed": False,
            "rolled_back": False,
            "actions": [],
            "network": before,
            "message": "Сеть и DNS уже в порядке — исправление не требуется.",
        }

    if not before.get("dns_failed") and not before.get("loopback_hijack"):
        return {
            "ok": False,
            "changed": False,
            "rolled_back": False,
            "actions": [],
            "network": before,
            "message": before.get("message") or "DNS резолвится, но нет TCP:443/TLS до Google API (проверьте VPN / фаервол).",
        }

    actions = []
    hosts_changed = False
    dns_changed = False

    if before.get("hosts_overrides"):
        try:
            commented = comment_hosts()
            if commented:
                hosts_changed = True
                actions.append(f"Закомментированы записи в hosts (бэкап создан): {len(commented)} шт.")
                flush()
                actions.append("DNS-кэш системы очищен.")
                after_hosts = check_fn(timeout=3.0)
                if after_hosts.get("ok"):
                    if restart_ls and os.name == "nt" and is_running_fn("manager"):
                        mark_hotswap_fn()
                        terminate_fn(["language_server"])
                        actions.append("Перезапущен language_server для обновления списка моделей.")
                    return {
                        "ok": True,
                        "changed": True,
                        "rolled_back": False,
                        "actions": actions,
                        "network": after_hosts,
                        "message": "DNS восстановлен после очистки конфликтующих записей в hosts (бэкап сохранён).",
                    }
        except PermissionError:
            return {
                "ok": False,
                "changed": False,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Нет прав администратора для правки файла hosts.",
            }
        except Exception as e:
            actions.append(f"Не удалось изменить hosts: {e}")

    if flush():
        actions.append("DNS-кэш системы очищен (flushdns).")
        after_flush = check_fn(timeout=3.0)
        if after_flush.get("ok"):
            if restart_ls and os.name == "nt" and is_running_fn("manager"):
                mark_hotswap_fn()
                terminate_fn(["language_server"])
                actions.append("Перезапущен language_server для обновления списка моделей.")
            return {
                "ok": True,
                "changed": True,
                "rolled_back": False,
                "actions": actions,
                "network": after_flush,
                "message": "DNS восстановлен после очистки системного DNS-кэша.",
            }

    if os.name == "nt":
        if not is_admin_fn():
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Для смены DNS адаптера нужны права администратора.",
            }
        adapters = snapshot_dns()
        if not adapters:
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Не удалось определить активный сетевой адаптер Windows.",
            }

        save_dns_backup(state_dir, {
            "platform": "windows",
            "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "adapters": adapters,
        })
        if not apply_dns(adapters, dns_servers=prefer_dns):
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": False,
                "actions": actions,
                "network": before,
                "message": "Не удалось применить DNS-серверы на сетевой адаптер.",
            }

        dns_changed = True
        flush()
        time.sleep(0.5)
        after_dns = check_fn(timeout=3.5)

        if after_dns.get("dns_failed") or after_dns.get("loopback_hijack"):
            restore_dns(adapters)
            flush()
            try:
                bp = dns_backup_path(state_dir)
                if os.path.isfile(bp):
                    os.remove(bp)
            except OSError:
                pass
            actions.append("Смена DNS не устранила сбой — прежние настройки DNS автоматически возвращены.")
            return {
                "ok": False,
                "changed": hosts_changed,
                "rolled_back": True,
                "actions": actions,
                "network": after_dns,
                "message": "Провайдер или VPN перехватывает DNS (автооткат выполнен). Включите другой VPN или проверьте роутер.",
            }

        adapter_names = ", ".join(a.get("alias", "?") for a in adapters)
        actions.append(f"Установлен DNS {', '.join(prefer_dns)} на адаптер: {adapter_names} (бэкап сохранён).")
        if restart_ls and is_running_fn("manager"):
            mark_hotswap_fn()
            terminate_fn(["language_server"])
            actions.append("Перезапущен language_server — модели в Antigravity подгрузятся автоматически.")
        return {
            "ok": bool(after_dns.get("ok")),
            "changed": True,
            "rolled_back": False,
            "actions": actions,
            "network": after_dns,
            "message": (
                f"DNS успешно исправлен ({', '.join(prefer_dns)}) — все серверы Google доступны! "
                "Можно откатить кнопкой «Вернуть мой DNS»."
                if after_dns.get("ok")
                else "DNS заработал (домены резолвятся), но TCP:443/TLS ограничен — проверьте VPN."
            ),
        }

    return {
        "ok": False,
        "changed": hosts_changed or dns_changed,
        "rolled_back": False,
        "actions": actions,
        "network": check_fn(timeout=3.0),
        "message": "Смените DNS системы на 1.1.1.1 / 8.8.8.8 вручную и перезапустите Antigravity.",
    }


def restore_network_dns(state_dir, restore_dns_fn=None, flush_fn=None, hosts_path_fn=None, is_admin_fn=is_admin):
    """Возвращает сохранённые настройки DNS и файла hosts из резервной копии DePatch."""
    restore_dns = restore_dns_fn or restore_windows_dns
    flush = flush_fn or flush_dns_cache
    get_hosts_path = hosts_path_fn or default_hosts_path
    bp = dns_backup_path(state_dir)
    hp_bak = hosts_backup_path(state_dir)
    restored = []

    if os.path.isfile(hp_bak):
        try:
            hosts_dst = get_hosts_path()
            if os.name == "nt":
                shutil.copy2(hp_bak, hosts_dst)
            else:
                with open(hp_bak, "rb") as f:
                    raw_hosts = f.read()
                atomic_replace_posix(hosts_dst, raw_hosts, meta_source=hosts_dst if os.path.isfile(hosts_dst) else hp_bak)
                try:
                    os.chmod(hosts_dst, 0o644)
                except OSError:
                    pass
            os.remove(hp_bak)
            restored.append("файл hosts")
        except Exception as e:
            return {"ok": False, "message": f"Не удалось восстановить файл hosts: {e}"}

    if os.path.isfile(bp):
        try:
            with open(bp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if os.name == "nt" and data.get("platform") == "windows":
                if not is_admin_fn():
                    return {"ok": False, "message": "Для возврата DNS адаптера нужны права администратора."}
                if restore_dns(data.get("adapters") or []):
                    restored.append("DNS адаптера")
                    os.remove(bp)
                else:
                    return {
                        "ok": False,
                        "message": "Не удалось восстановить DNS адаптера (резервная копия сохранена).",
                    }
            else:
                os.remove(bp)
        except Exception as e:
            return {"ok": False, "message": f"Не удалось восстановить DNS: {e}"}

    if not restored:
        return {"ok": False, "message": "Резервная копия DNS/hosts не найдена."}

    flush()
    return {
        "ok": True,
        "restored": restored,
        "message": f"Прежние сетевые настройки восстановлены ({', '.join(restored)}).",
    }
