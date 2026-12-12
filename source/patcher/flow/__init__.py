"""Flow extension management, Chrome status/log sync, and domain diagnostics for DePatch."""

from .manager import (
    FLOW_DOMAINS,
    check_flow_domains,
    get_browser_flow_status,
    get_bundled_extension_dir,
    get_flow_extension_status,
    get_installed_extension_dir,
    install_flow_extension,
    open_browser_extensions_page,
    read_chrome_flow_logs,
    sync_chrome_flow_logs,
    uninstall_flow_extension,
)

__all__ = [
    "FLOW_DOMAINS",
    "check_flow_domains",
    "get_browser_flow_status",
    "get_bundled_extension_dir",
    "get_flow_extension_status",
    "get_installed_extension_dir",
    "install_flow_extension",
    "open_browser_extensions_page",
    "read_chrome_flow_logs",
    "sync_chrome_flow_logs",
    "uninstall_flow_extension",
]
