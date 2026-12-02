from patcher.core.engine import (
    TARGET_ORDER,
    get_state_dir,
    load_config,
    save_config,
    discover_all,
    set_custom_path,
    patch_target,
    restore_target,
    patch_all,
)
from patcher.core.guard import (
    run_guard_once,
    run_guard_loop,
    get_autostart_status,
    install_autostart,
    uninstall_autostart,
    read_guard_logs,
    append_guard_log,
)
