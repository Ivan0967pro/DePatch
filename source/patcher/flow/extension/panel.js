'use strict';

const FLOW_URL = 'https://flow.google.com/';
const CONTENT_SCRIPT_ID = 'flow-helper';

const statusCard = document.getElementById('status-card');
const statusTitle = document.getElementById('status-title');
const statusDesc = document.getElementById('status-desc');
const statusBadge = document.getElementById('status-badge');
const specPill = document.getElementById('spec-pill');
const toggleChk = document.getElementById('toggle-chk');
const errorBox = document.getElementById('error-box');
const errorText = document.getElementById('error-text');
const openBtn = document.getElementById('open-btn');
const reloadBtn = document.getElementById('reload-btn');
const logList = document.getElementById('log-list');
const clearLogsBtn = document.getElementById('clear-logs-btn');
const copyLogsBtn = document.getElementById('copy-logs-btn');

let activeTab = null;

function setCardState(state, title, desc, badge) {
  if (statusCard) statusCard.dataset.state = state;
  if (statusTitle) statusTitle.textContent = title;
  if (statusDesc) statusDesc.textContent = desc;
  if (statusBadge) statusBadge.textContent = badge;
}

function showError(msg) {
  if (!errorBox || !errorText) return;
  if (!msg) {
    errorBox.hidden = true;
    errorText.textContent = '';
  } else {
    errorBox.hidden = false;
    errorText.textContent = msg;
  }
}

function formatTime(ts) {
  try {
    const d = new Date(ts);
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  } catch {
    return '--:--:--';
  }
}

function renderLogs(logs) {
  if (!logList) return;
  logList.textContent = '';
  if (!Array.isArray(logs) || logs.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'dp-log-empty';
    empty.textContent = 'Событий пока нет — открой flow.google.com';
    logList.appendChild(empty);
    return;
  }
  for (const item of logs.slice(-25)) {
    const line = document.createElement('div');
    const lvl = ['ok', 'warn', 'err', 'info'].includes(item.level) ? item.level : 'info';
    line.className = `dp-log-line ${lvl}`;
    line.textContent = `[${formatTime(item.ts)}] ${item.msg}`;
    logList.appendChild(line);
  }
  logList.scrollTop = logList.scrollHeight;
}

async function loadLogs() {
  try {
    const res = await chrome.runtime.sendMessage({ type: 'getFlowLogs' });
    renderLogs(res?.logs || []);
  } catch {
    renderLogs([]);
  }
}

async function isScriptEnabled() {
  try {
    const scripts = await chrome.scripting.getRegisteredContentScripts({ ids: [CONTENT_SCRIPT_ID] });
    return scripts.length > 0;
  } catch {
    return false;
  }
}

async function checkTabStatus() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tab || null;
  } catch {
    activeTab = null;
  }

  const enabled = await isScriptEnabled();
  if (toggleChk) {
    toggleChk.checked = enabled;
    toggleChk.disabled = false;
  }

  try {
    const ota = await chrome.runtime.sendMessage({ type: 'getOtaStatus' });
    if (ota?.spec && specPill) {
      const ids = Array.isArray(ota.spec.rpcids) ? ota.spec.rpcids.join(', ') : (ota.spec.rpcids || 'cPZSdc');
      specPill.textContent = `Схема v${ota.spec.v || 2} · ${ids}`;
    }
  } catch {}

  if (!enabled) {
    setCardState('disabled', 'Патч выключен', 'Перехват отключён. Включи переключатель справа.', 'ВЫКЛ');
    return;
  }

  const onFlow = Boolean(activeTab?.url && activeTab.url.startsWith(FLOW_URL));
  if (!onFlow) {
    setCardState('enabled', 'Готов к работе', 'Расширение активно. Открой flow.google.com.', 'ГОТОВ');
    return;
  }

  try {
    const diag = await chrome.tabs.sendMessage(activeTab.id, { type: 'status' });
    if (diag?.applied) {
      setCardState('active', 'Google Flow разблокирован', 'Ответ сервера успешно пропатчен в памяти.', 'АКТИВЕН');
    } else if (diag?.state === 'armed') {
      setCardState('armed', 'Ожидание запроса', 'Перехватчик загружен. Обнови страницу при блокировке.', 'ОЖИДАНИЕ');
    } else if (String(diag?.state || '').includes('mismatch')) {
      setCardState('error', 'Схема изменилась', 'Google обновил структуру RPC — проверь журнал.', 'ОШИБКА');
    } else {
      setCardState('reloadTab', 'Обнови вкладку', 'Перезагрузи страницу flow.google.com для активации.', 'ОБНОВИТЬ');
    }
  } catch {
    setCardState('reloadTab', 'Обнови вкладку', 'Перезагрузи страницу flow.google.com для активации.', 'ОБНОВИТЬ');
  }
}

if (toggleChk) {
  toggleChk.addEventListener('change', async () => {
    showError('');
    const nextEnabled = toggleChk.checked;
    try {
      const res = await chrome.runtime.sendMessage({ type: 'setEnabled', enabled: nextEnabled });
      if (!res?.ok) throw new Error(res?.error || 'Не удалось сохранить состояние');
      await checkTabStatus();
      await loadLogs();
    } catch (err) {
      toggleChk.checked = !nextEnabled;
      showError(err?.message || 'Ошибка переключения');
    }
  });
}

if (openBtn) {
  openBtn.addEventListener('click', () => {
    chrome.tabs.create({ url: FLOW_URL });
  });
}

if (reloadBtn) {
  reloadBtn.addEventListener('click', async () => {
    if (activeTab?.id) {
      await chrome.tabs.reload(activeTab.id);
      setTimeout(() => {
        checkTabStatus();
        loadLogs();
      }, 600);
    } else {
      chrome.tabs.create({ url: FLOW_URL });
    }
  });
}

if (clearLogsBtn) {
  clearLogsBtn.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'clearFlowLogs' }).catch(() => {});
    renderLogs([]);
  });
}

if (copyLogsBtn) {
  copyLogsBtn.addEventListener('click', async () => {
    try {
      const res = await chrome.runtime.sendMessage({ type: 'getFlowLogs' });
      const text = (res?.logs || [])
        .map((l) => `[${formatTime(l.ts)}] [${l.code}] ${l.msg}`)
        .join('\n') || 'Журнал пуст';
      await navigator.clipboard.writeText(text);
      copyLogsBtn.textContent = 'ОК!';
      setTimeout(() => {
        copyLogsBtn.textContent = 'Копия';
      }, 1200);
    } catch {}
  });
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.depatchFlowLogs) {
    renderLogs(changes.depatchFlowLogs.newValue || []);
    checkTabStatus();
  }
});

checkTabStatus();
loadLogs();
