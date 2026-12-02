import html as _html


def render_index_html(token, version, repo_url):
    safe_token = _html.escape(token, quote=True)
    safe_ver = _html.escape(version, quote=True)
    safe_repo = _html.escape(repo_url, quote=True)

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DePatch v{safe_ver} — Antigravity &amp; Gemini</title>
<style>
  :root {{
    --bg: #070b14;
    --bg2: #0d1424;
    --card: rgba(17, 25, 44, 0.78);
    --card-border: rgba(148, 163, 184, 0.16);
    --card-hover: rgba(56, 189, 248, 0.35);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --cyan: #38bdf8;
    --indigo: #818cf8;
    --emerald: #34d399;
    --amber: #fbbf24;
    --rose: #fb7185;
    --radius: 18px;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Ubuntu, sans-serif;
    background:
      radial-gradient(900px 500px at 12% -10%, rgba(56, 189, 248, 0.16), transparent 60%),
      radial-gradient(800px 500px at 88% 0%, rgba(129, 140, 248, 0.16), transparent 55%),
      radial-gradient(700px 450px at 50% 105%, rgba(52, 211, 153, 0.09), transparent 60%),
      var(--bg);
    color: var(--text);
    min-height: 100vh;
    line-height: 1.5;
    padding: 28px 20px 64px;
  }}
  .wrap {{
    max-width: 1080px;
    margin: 0 auto;
  }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 24px;
    padding: 20px 24px;
    border-radius: var(--radius);
    background: var(--card);
    border: 1px solid var(--card-border);
    backdrop-filter: blur(18px);
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 14px;
  }}
  .logo {{
    width: 48px;
    height: 48px;
    border-radius: 14px;
    background: linear-gradient(135deg, #38bdf8, #818cf8 60%, #34d399);
    display: grid;
    place-items: center;
    font-weight: 900;
    font-size: 20px;
    color: #06101f;
    box-shadow: 0 8px 24px rgba(56, 189, 248, 0.35);
    flex-shrink: 0;
  }}
  .brand h1 {{
    font-size: 22px;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 10px;
  }}
  .ver-pill {{
    font-size: 12px;
    font-weight: 700;
    padding: 3px 9px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.16);
    color: var(--cyan);
    border: 1px solid rgba(56, 189, 248, 0.35);
  }}
  .brand p {{
    color: var(--muted);
    font-size: 13px;
    margin-top: 2px;
  }}
  .meta-row {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  .chip {{
    font-size: 12px;
    padding: 6px 12px;
    border-radius: 999px;
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid var(--card-border);
    color: #cbd5e1;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }}
  .chip.ok {{ color: var(--emerald); border-color: rgba(52, 211, 153, 0.35); }}
  .chip.warn {{ color: var(--amber); border-color: rgba(251, 191, 36, 0.35); }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 22px;
  }}
  .toolbar-left, .toolbar-right {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  button, .btn-link {{
    appearance: none;
    border: 1px solid transparent;
    border-radius: 12px;
    padding: 10px 16px;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    transition: transform .12s ease, background .18s ease, border-color .18s ease, box-shadow .18s ease, opacity .15s ease;
    text-decoration: none;
    color: var(--text);
    background: rgba(30, 41, 59, 0.85);
    border-color: var(--card-border);
  }}
  button:hover:not(:disabled), .btn-link:hover {{
    transform: translateY(-1px);
    border-color: rgba(148, 163, 184, 0.4);
    background: rgba(51, 65, 85, 0.9);
  }}
  button:disabled {{
    opacity: 0.45;
    cursor: not-allowed;
    transform: none;
  }}
  .btn-primary {{
    background: linear-gradient(135deg, #0ea5e9, #6366f1);
    color: #fff;
    border-color: rgba(129, 140, 248, 0.5);
    box-shadow: 0 8px 24px rgba(14, 165, 233, 0.28);
  }}
  .btn-primary:hover:not(:disabled) {{
    background: linear-gradient(135deg, #38bdf8, #818cf8);
    box-shadow: 0 10px 28px rgba(56, 189, 248, 0.4);
  }}
  .btn-emerald {{
    background: linear-gradient(135deg, #059669, #10b981);
    color: #fff;
    border-color: rgba(52, 211, 153, 0.5);
    box-shadow: 0 8px 24px rgba(16, 185, 129, 0.25);
  }}
  .btn-emerald:hover:not(:disabled) {{
    background: linear-gradient(135deg, #10b981, #34d399);
  }}
  .btn-amber {{
    background: rgba(245, 158, 11, 0.14);
    color: var(--amber);
    border-color: rgba(251, 191, 36, 0.35);
  }}
  .btn-amber:hover:not(:disabled) {{
    background: rgba(245, 158, 11, 0.24);
  }}
  .btn-danger {{
    background: rgba(244, 63, 94, 0.13);
    color: var(--rose);
    border-color: rgba(251, 113, 133, 0.35);
  }}
  .btn-danger:hover:not(:disabled) {{
    background: rgba(244, 63, 94, 0.24);
  }}
  .toggle {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: #cbd5e1;
    cursor: pointer;
    user-select: none;
    padding: 8px 12px;
    border-radius: 12px;
    background: rgba(15, 23, 42, 0.7);
    border: 1px solid var(--card-border);
  }}
  .toggle input {{
    accent-color: var(--cyan);
    width: 15px;
    height: 15px;
    cursor: pointer;
  }}
  .banner-update {{
    display: none;
    margin-bottom: 18px;
    padding: 14px 18px;
    border-radius: 14px;
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(52, 211, 153, 0.4);
    color: #d1fae5;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }}
  .banner-update.show {{ display: flex; }}
  .hero-card {{
    position: relative;
    overflow: hidden;
    border-radius: 22px;
    padding: 26px;
    margin-bottom: 20px;
    background:
      linear-gradient(135deg, rgba(14, 165, 233, 0.14), rgba(99, 102, 241, 0.12) 55%, rgba(16, 185, 129, 0.08)),
      var(--card);
    border: 1px solid rgba(56, 189, 248, 0.42);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.06);
  }}
  .hero-badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 4px 10px;
    border-radius: 999px;
    background: linear-gradient(135deg, #38bdf8, #818cf8);
    color: #06101f;
    margin-bottom: 10px;
  }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
    gap: 18px;
    margin-bottom: 22px;
  }}
  .card {{
    border-radius: var(--radius);
    padding: 20px;
    background: var(--card);
    border: 1px solid var(--card-border);
    backdrop-filter: blur(14px);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 16px;
    transition: border-color .2s ease, transform .15s ease;
  }}
  .card:hover {{
    border-color: var(--card-hover);
  }}
  .card-head {{
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }}
  .card-title {{
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }}
  .hero-card .card-title {{
    font-size: 24px;
  }}
  .card-sub {{
    font-size: 13px;
    color: var(--muted);
    margin-top: 3px;
  }}
  .status-badge {{
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    font-weight: 700;
    padding: 5px 11px;
    border-radius: 999px;
    white-space: nowrap;
    flex-shrink: 0;
  }}
  .dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    display: inline-block;
  }}
  .st-patched {{
    background: rgba(16, 185, 129, 0.16);
    color: var(--emerald);
    border: 1px solid rgba(52, 211, 153, 0.4);
  }}
  .st-patched .dot {{ background: var(--emerald); box-shadow: 0 0 10px var(--emerald); }}
  .st-unpatched {{
    background: rgba(245, 158, 11, 0.16);
    color: var(--amber);
    border: 1px solid rgba(251, 191, 36, 0.4);
  }}
  .st-unpatched .dot {{ background: var(--amber); box-shadow: 0 0 10px var(--amber); }}
  .st-not_found, .st-unknown {{
    background: rgba(148, 163, 184, 0.12);
    color: var(--muted);
    border: 1px solid rgba(148, 163, 184, 0.28);
  }}
  .st-not_found .dot, .st-unknown .dot {{ background: var(--muted); }}
  .kv-box {{
    background: rgba(7, 11, 20, 0.55);
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 12px;
    padding: 12px 14px;
    font-size: 12.5px;
    display: grid;
    gap: 6px;
  }}
  .kv-line {{
    display: flex;
    gap: 8px;
    align-items: baseline;
  }}
  .kv-k {{
    color: var(--muted);
    min-width: 78px;
    flex-shrink: 0;
  }}
  .kv-v {{
    color: #e2e8f0;
    word-break: break-all;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
  }}
  .actions {{
    display: flex;
    flex-wrap: wrap;
    gap: 9px;
  }}
  .guard-card {{
    border-radius: var(--radius);
    padding: 22px 24px;
    margin-bottom: 22px;
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.10), rgba(56, 189, 248, 0.08)), var(--card);
    border: 1px solid rgba(52, 211, 153, 0.32);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }}
  .guard-info {{
    max-width: 650px;
  }}
  .guard-info h2 {{
    font-size: 18px;
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 6px;
  }}
  .guard-info p {{
    font-size: 13.5px;
    color: #cbd5e1;
  }}
  .log-panel {{
    border-radius: var(--radius);
    background: rgba(7, 11, 20, 0.88);
    border: 1px solid var(--card-border);
    overflow: hidden;
  }}
  .log-head {{
    padding: 12px 18px;
    background: rgba(15, 23, 42, 0.85);
    border-bottom: 1px solid var(--card-border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 13px;
    font-weight: 600;
    color: #cbd5e1;
  }}
  .log-body {{
    padding: 14px 18px;
    max-height: 220px;
    overflow-y: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: #94a3b8;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .log-line {{ padding: 2px 0; }}
  .log-line.ok {{ color: var(--emerald); }}
  .log-line.err {{ color: var(--rose); }}
  .modal-bg {{
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.72);
    backdrop-filter: blur(8px);
    display: none;
    place-items: center;
    padding: 20px;
    z-index: 50;
  }}
  .modal-bg.open {{ display: grid; }}
  .modal {{
    width: 100%;
    max-width: 560px;
    border-radius: 20px;
    background: #0f172a;
    border: 1px solid rgba(56, 189, 248, 0.35);
    padding: 24px;
    box-shadow: 0 30px 70px rgba(0, 0, 0, 0.6);
  }}
  .modal h3 {{ font-size: 18px; margin-bottom: 8px; }}
  .modal p {{ font-size: 13px; color: var(--muted); margin-bottom: 14px; }}
  .modal input {{
    width: 100%;
    padding: 12px 14px;
    border-radius: 12px;
    border: 1px solid rgba(148, 163, 184, 0.3);
    background: #070b14;
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
    margin-bottom: 16px;
  }}
  .modal input:focus {{ outline: none; border-color: var(--cyan); }}
  .toast-wrap {{
    position: fixed;
    right: 20px;
    bottom: 20px;
    display: grid;
    gap: 10px;
    z-index: 60;
    max-width: 420px;
  }}
  .toast {{
    padding: 13px 16px;
    border-radius: 14px;
    background: #0f172a;
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: var(--text);
    font-size: 13.5px;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.5);
    animation: slideIn .2s ease;
  }}
  .toast.ok {{ border-color: rgba(52, 211, 153, 0.6); }}
  .toast.err {{ border-color: rgba(251, 113, 133, 0.65); }}
  @keyframes slideIn {{
    from {{ opacity: 0; transform: translateY(10px); }}
    to {{ opacity: 1; transform: translateY(0); }}
  }}
  footer {{
    margin-top: 24px;
    text-align: center;
    font-size: 12.5px;
    color: var(--muted);
  }}
  footer a {{ color: var(--cyan); text-decoration: none; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">DP</div>
      <div>
        <h1>DePatch <span class="ver-pill">v{safe_ver}</span></h1>
        <p>Google Antigravity 2.0 • IDE • CLI (agy) • Gemini VS Code — снятие региональных ограничений</p>
      </div>
    </div>
    <div class="meta-row">
      <span class="chip" id="osChip">Определение ОС...</span>
      <span class="chip" id="adminChip">Права...</span>
      <a class="btn-link" href="{safe_repo}" target="_blank" rel="noopener">GitHub</a>
      <button class="btn-danger" onclick="shutdownApp()">Завершить</button>
    </div>
  </header>

  <div class="banner-update" id="updateBanner">
    <span id="updateText">Доступна новая версия DePatch</span>
    <a class="btn-link btn-emerald" id="updateLink" href="{safe_repo}/releases" target="_blank" rel="noopener">Скачать обновление</a>
  </div>

  <div class="toolbar">
    <div class="toolbar-left">
      <button class="btn-primary" id="btnPatchAll" onclick="patchAll()">⚡ Пропатчить всё в 1 клик</button>
      <button onclick="refreshState(true)">🔄 Пересканировать</button>
      <button onclick="checkUpdates()">☁️ Проверить обновления</button>
    </div>
    <div class="toolbar-right">
      <label class="toggle" title="Автоматически закрывать процессы Antigravity, если файл занят">
        <input type="checkbox" id="autoCloseToggle" checked>
        Авто-закрытие процессов при блокировке
      </label>
    </div>
  </div>

  <div id="heroSlot"></div>
  <div class="grid" id="cardsGrid"></div>

  <section class="guard-card">
    <div class="guard-info">
      <h2>🛡️ Авто-защита от обновлений Antigravity <span class="status-badge st-unpatched" id="guardBadge"><span class="dot"></span><span id="guardBadgeText">Проверка...</span></span></h2>
      <p>Поддерживает любые обновления Google Antigravity без слёта регионального доступа: фоновый сторож отслеживает замену файлов и автоматически восстанавливает патч и подпись.</p>
      <p style="margin-top:6px;font-size:12px;color:#94a3b8" id="guardMethod"></p>
    </div>
    <div class="actions">
      <button class="btn-emerald" id="btnGuardToggle" onclick="toggleGuard()">Включить авто-защиту</button>
      <button onclick="runGuardOnce()">Проверить сейчас</button>
    </div>
  </section>

  <section class="log-panel">
    <div class="log-head">
      <span>📋 Журнал операций и Update Guard (~/.depatch/guard.log)</span>
      <span id="logCount" style="color:#94a3b8;font-weight:400"></span>
    </div>
    <div class="log-body" id="logBody">Загрузка состояния...</div>
  </section>

  <footer>
    DePatch v{safe_ver} • GPL-3.0 • Работает локально на 127.0.0.1 без телеметрии • <a href="{safe_repo}" target="_blank" rel="noopener">{safe_repo}</a>
  </footer>
</div>

<div class="modal-bg" id="pathModal">
  <div class="modal">
    <h3 id="modalTitle">Указать путь вручную</h3>
    <p id="modalDesc">Укажите путь к папке приложения или напрямую к целевому файлу. Оставьте пустым, чтобы вернуть автопоиск.</p>
    <input type="text" id="modalInput" placeholder="/Applications/Antigravity.app или C:\\...\\language_server.exe">
    <div class="actions" style="justify-content:flex-end">
      <button onclick="closePathModal()">Отмена</button>
      <button class="btn-amber" onclick="savePath(true)">Сбросить на автопоиск</button>
      <button class="btn-primary" onclick="savePath(false)">Сохранить путь</button>
    </div>
  </div>
</div>

<div class="toast-wrap" id="toastWrap"></div>

<script>
const TOKEN = "{safe_token}";
let STATE = null;
let BUSY = false;
let MODAL_TARGET = "";

const STATUS_MAP = {{
  patched: {{ label: "Пропатчен", cls: "st-patched" }},
  unpatched: {{ label: "Требуется патч", cls: "st-unpatched" }},
  not_found: {{ label: "Не найден", cls: "st-not_found" }},
  unknown: {{ label: "Неизвестная сборка", cls: "st-unknown" }},
}};

function esc(s) {{
  return String(s ?? "").replace(/[&<>"]/g, c => ({{ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }}[c]));
}}

function toast(msg, kind = "info") {{
  const wrap = document.getElementById("toastWrap");
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => {{ el.style.opacity = "0"; setTimeout(() => el.remove(), 220); }}, 4500);
}}

async function api(url, method = "GET", body = null) {{
  const opts = {{ method, headers: {{ "X-DePatch-Token": TOKEN }} }};
  if (body !== null) {{
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }}
  const res = await fetch(url, opts);
  return await res.json();
}}

function setBusy(v) {{
  BUSY = v;
  document.querySelectorAll("button").forEach(b => {{
    if (b.dataset.keepEnabled !== "1") b.disabled = v;
  }});
}}

function renderCardHtml(t, isHero) {{
  const st = STATUS_MAP[t.status] || STATUS_MAP.unknown;
  const verLine = t.version ? `<div class="kv-line"><span class="kv-k">Версия:</span><span class="kv-v">${{esc(t.version)}}</span></div>` : "";
  const gateLine = (t.found && t.gate) ? `<div class="kv-line"><span class="kv-k">Сигнатура:</span><span class="kv-v">${{esc(t.gate)}}</span></div>` : "";
  const bakLine = t.found ? `<div class="kv-line"><span class="kv-k">Бэкап:</span><span class="kv-v">${{t.has_backup ? "есть (можно откатить)" : "создастся перед патчем"}}</span></div>` : "";

  let extraRows = "";
  let extraBtn = "";
  if (t.id === "vscode" && t.extra) {{
    const ex = t.extra;
    const ast = STATUS_MAP[ex.agy_status] || STATUS_MAP.not_found;
    extraRows = `
      <div class="kv-line"><span class="kv-k">AGY бинарь:</span><span class="kv-v">${{esc(ex.agy_path || "Не найден (~/.gemini/bin)")}}</span></div>
      <div class="kv-line"><span class="kv-k">Статус AGY:</span><span class="kv-v">${{esc(ast.label)}} (${{esc(ex.agy_size)}})</span></div>
    `;
    extraBtn = `<button onclick="openPathModal('vscode_agy', '${{esc(ex.agy_path || "")}}')">Путь AGY</button>`;
  }}

  const patchLabel = t.status === "patched" ? "Переприменить патч" : (isHero ? "⚡ Пропатчить Antigravity 2.0" : "Пропатчить");
  const patchCls = t.status === "patched" ? "" : (isHero ? "btn-primary" : "btn-emerald");

  return `
    <article class="${{isHero ? "hero-card" : "card"}}">
      <div>
        ${{isHero ? '<div class="hero-badge">★ #1 Главная цель • Antigravity 2.0</div>' : ""}}
        <div class="card-head">
          <div>
            <div class="card-title">${{esc(t.name)}}</div>
            <div class="card-sub">${{esc(t.subtitle)}}</div>
          </div>
          <span class="status-badge ${{st.cls}}"><span class="dot"></span>${{st.label}}</span>
        </div>
      </div>

      <div class="kv-box">
        <div class="kv-line"><span class="kv-k">Файл:</span><span class="kv-v">${{esc(t.path || "Не найден автоматически")}}</span></div>
        ${{verLine}}
        <div class="kv-line"><span class="kv-k">Размер:</span><span class="kv-v">${{esc(t.size_human)}}</span></div>
        ${{gateLine}}
        ${{bakLine}}
        ${{extraRows}}
      </div>

      <div class="actions">
        <button class="${{patchCls}}" ${{!t.found ? "disabled" : ""}} onclick="patchOne('${{t.id}}', ${{t.status === "patched"}})">${{patchLabel}}</button>
        <button class="btn-amber" ${{!t.has_backup ? "disabled" : ""}} onclick="restoreOne('${{t.id}}')">Откатить</button>
        <button onclick="openPathModal('${{t.id}}', '${{esc(t.path || "")}}')">Указать путь</button>
        ${{extraBtn}}
      </div>
    </article>
  `;
}}

function render(state) {{
  STATE = state;
  const app = state.app;
  document.getElementById("osChip").textContent = "💻 " + app.os;
  const adminChip = document.getElementById("adminChip");
  adminChip.textContent = app.is_admin ? "🔑 Права администратора" : "👤 Обычный пользователь";
  adminChip.className = "chip " + (app.is_admin ? "ok" : "warn");

  const upd = state.update || {{}};
  const banner = document.getElementById("updateBanner");
  if (upd.state === "update_available") {{
    document.getElementById("updateText").textContent = `Доступна новая версия DePatch ${{upd.tag}} (текущая v${{app.version}})`;
    document.getElementById("updateLink").href = upd.url || app.releases_url;
    banner.classList.add("show");
  }} else {{
    banner.classList.remove("show");
  }}

  const targets = state.targets || [];
  const hero = targets.find(t => t.id === "manager");
  const rest = targets.filter(t => t.id !== "manager");

  document.getElementById("heroSlot").innerHTML = hero ? renderCardHtml(hero, true) : "";
  document.getElementById("cardsGrid").innerHTML = rest.map(t => renderCardHtml(t, false)).join("");

  const guard = state.guard || {{}};
  const gBadge = document.getElementById("guardBadge");
  const gText = document.getElementById("guardBadgeText");
  const gBtn = document.getElementById("btnGuardToggle");
  if (guard.enabled) {{
    gBadge.className = "status-badge st-patched";
    gText.textContent = "Активна";
    gBtn.textContent = "Отключить авто-защиту";
    gBtn.className = "btn-danger";
  }} else {{
    gBadge.className = "status-badge st-unpatched";
    gText.textContent = "Выключена";
    gBtn.textContent = "Включить авто-защиту";
    gBtn.className = "btn-emerald";
  }}
  document.getElementById("guardMethod").textContent = "Режим автозапуска: " + (guard.method || "не настроено");

  const logs = state.logs || [];
  document.getElementById("logCount").textContent = logs.length ? `Записей: ${{logs.length}}` : "Пока пусто";
  const logBody = document.getElementById("logBody");
  if (!logs.length) {{
    logBody.textContent = "Событий пока нет — нажмите «Пропатчить Antigravity 2.0» или включите «Авто-защиту от обновлений».";
  }} else {{
    logBody.innerHTML = logs.map(ln => {{
      const cls = /успешно|восстановлен|актуальны|включена|установлена/i.test(ln) ? "ok" : (/ошибка|не удалось|нет доступа/i.test(ln) ? "err" : "");
      return `<div class="log-line ${{cls}}">${{esc(ln)}}</div>`;
    }}).join("");
    logBody.scrollTop = logBody.scrollHeight;
  }}
}}

async function refreshState(showToast = false) {{
  try {{
    const data = await api("/api/state");
    render(data);
    if (showToast) toast("Сканирование завершено", "ok");
  }} catch (e) {{
    toast("Ошибка связи с локальным сервером DePatch", "err");
  }}
}}

async function patchOne(targetId, force) {{
  if (BUSY) return;
  setBusy(true);
  try {{
    const autoClose = document.getElementById("autoCloseToggle").checked;
    const data = await api("/api/patch", "POST", {{ target: targetId, force, auto_close: autoClose }});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Готово", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function restoreOne(targetId) {{
  if (BUSY) return;
  if (!confirm("Восстановить оригинальный файл из резервной копии?")) return;
  setBusy(true);
  try {{
    const data = await api("/api/restore", "POST", {{ target: targetId }});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Готово", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function patchAll() {{
  if (BUSY) return;
  setBusy(true);
  try {{
    const autoClose = document.getElementById("autoCloseToggle").checked;
    const data = await api("/api/patch-all", "POST", {{ auto_close: autoClose }});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Готово", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function toggleGuard() {{
  if (BUSY || !STATE) return;
  setBusy(true);
  try {{
    const ep = STATE.guard && STATE.guard.enabled ? "/api/guard/uninstall" : "/api/guard/install";
    const data = await api(ep, "POST", {{}});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Готово", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function runGuardOnce() {{
  if (BUSY) return;
  setBusy(true);
  try {{
    const autoClose = document.getElementById("autoCloseToggle").checked;
    const data = await api("/api/guard/run-once", "POST", {{ auto_close: autoClose }});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Проверка завершена", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function checkUpdates() {{
  if (BUSY) return;
  setBusy(true);
  try {{
    const data = await api("/api/update-check", "POST", {{}});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Проверка обновлений выполнена", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

const TARGET_TITLES = {{
  manager: "Antigravity 2.0",
  ide: "Antigravity IDE",
  agy: "Antigravity CLI (agy)",
  vscode: "VS Code расширение",
  vscode_agy: "VS Code бинарь (~/.gemini/bin)",
}};

function openPathModal(targetId, currentPath) {{
  MODAL_TARGET = targetId;
  document.getElementById("modalTitle").textContent = "Путь для: " + (TARGET_TITLES[targetId] || targetId);
  document.getElementById("modalInput").value = currentPath || "";
  document.getElementById("pathModal").classList.add("open");
  setTimeout(() => document.getElementById("modalInput").focus(), 50);
}}

function closePathModal() {{
  document.getElementById("pathModal").classList.remove("open");
}}

async function savePath(reset) {{
  const raw = reset ? "" : document.getElementById("modalInput").value.trim();
  closePathModal();
  setBusy(true);
  try {{
    const data = await api("/api/path", "POST", {{ target: MODAL_TARGET, path: raw }});
    render(data);
    const r = data.result || {{}};
    toast(r.message || "Путь обновлён", r.ok ? "ok" : "err");
  }} finally {{
    setBusy(false);
  }}
}}

async function shutdownApp() {{
  try {{ await api("/api/shutdown", "POST", {{}}); }} catch (e) {{}}
  document.body.innerHTML = '<div style="display:grid;place-items:center;min-height:80vh;text-align:center;color:#94a3b8"><div><h2 style="color:#f1f5f9;margin-bottom:8px">DePatch остановлен</h2><p>Эту вкладку можно закрыть.</p></div></div>';
}}

refreshState(false);
</script>
</body>
</html>
"""
