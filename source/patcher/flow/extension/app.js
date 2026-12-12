importScripts('error-reporter.js');

const CURRENT_VERSION = '1.5.0';
const ERROR_STORAGE_KEY = 'errorLogs';
const FLOW_LOGS_KEY = 'depatchFlowLogs';
const MAX_FLOW_LOGS = 40;

const LOCAL_SPEC = {
  v: 2,
  origin: 'https://flow.google.com',
  path: '/_/AiSandboxAngularFrontend/data/batchexecute',
  rpcids: ['cPZSdc'],
  tag: 'wrb.fr',
  flagIndex: 30,
  rules: { 30: true, 31: true },
  minLength: 32,
};

async function appendFlowLog(rawEntry) {
  try {
    const entry = {
      ts: Number.isFinite(rawEntry?.ts) ? rawEntry.ts : Date.now(),
      level: String(rawEntry?.level || 'info').slice(0, 12),
      code: String(rawEntry?.code || 'EVENT').slice(0, 40),
      msg: String(rawEntry?.msg || '').slice(0, 220),
    };
    if (!entry.msg) return [];
    const data = await chrome.storage.local.get([FLOW_LOGS_KEY]);
    const list = Array.isArray(data?.[FLOW_LOGS_KEY]) ? data[FLOW_LOGS_KEY] : [];
    const next = list.concat([entry]).slice(-MAX_FLOW_LOGS);
    await chrome.storage.local.set({ [FLOW_LOGS_KEY]: next });
    return next;
  } catch {
    return [];
  }
}

async function recordError(rawError) {
  try {
    const data = await chrome.storage.local.get([ERROR_STORAGE_KEY]);
    const nextLogs = FlowPassErrorReporter.appendErrorLog(data?.[ERROR_STORAGE_KEY], rawError);
    await chrome.storage.local.set({ [ERROR_STORAGE_KEY]: nextLogs });
    await appendFlowLog({
      level: 'err',
      code: rawError?.code || 'ERROR',
      msg: rawError?.message || 'Ошибка расширения',
    });
    return nextLogs;
  } catch {
    return [];
  }
}

self.addEventListener('error', (event) => {
  recordError({
    source: 'background',
    code: 'UNCAUGHT_ERROR',
    message: event?.message || 'Uncaught service worker error',
    stack: event?.error?.stack || '',
  });
});

self.addEventListener('unhandledrejection', (event) => {
  const reason = event?.reason;
  recordError({
    source: 'background',
    code: 'UNHANDLED_REJECTION',
    message: reason?.message || String(reason || 'Unhandled promise rejection'),
    stack: reason?.stack || '',
  });
});

const registration = {
  id: 'flow-helper',
  matches: ['https://flow.google.com/*'],
  js: ['engine.js'],
  runAt: 'document_start',
  world: 'MAIN',
  persistAcrossSessions: true,
};
const REGISTRATIONS = [registration];
const REGISTRATION_IDS = REGISTRATIONS.map((a) => a.id);

function isValidSpec(s) {
  if (!s || typeof s !== 'object') return false;
  if (typeof s.origin !== 'string' || !s.origin.startsWith('https://')) return false;
  if (typeof s.path !== 'string' || !s.path.startsWith('/')) return false;
  const hasRpc =
    (typeof s.rpcids === 'string' && s.rpcids.trim().length > 0) ||
    (Array.isArray(s.rpcids) && s.rpcids.some((id) => typeof id === 'string' && id.trim().length > 0));
  if (!hasRpc) return false;
  if (typeof s.tag !== 'string' || !s.tag.trim()) return false;
  if (!Number.isInteger(s.flagIndex) || s.flagIndex < 0 || s.flagIndex > 500) return false;
  return true;
}

async function readBundledSpec() {
  try {
    const res = await fetch(chrome.runtime.getURL('ota-spec.json'), { cache: 'no-store' });
    if (res.ok) {
      const json = await res.json();
      if (isValidSpec(json?.spec)) {
        return json;
      }
    }
  } catch {}
  return { version: CURRENT_VERSION, localOnly: true, spec: LOCAL_SPEC };
}

async function getActiveSpec() {
  try {
    const data = await chrome.storage.local.get(['otaSpec']);
    if (data?.otaSpec && isValidSpec(data.otaSpec)) {
      return data.otaSpec;
    }
  } catch {}
  return LOCAL_SPEC;
}

async function broadcastSpecUpdate(spec) {
  try {
    const tabs = await chrome.tabs.query({ url: 'https://flow.google.com/*' });
    for (const tab of tabs) {
      if (tab.id) {
        chrome.tabs.sendMessage(tab.id, {
          type: 'cfc-flow-spec-update',
          spec,
        }).catch(() => {});
      }
    }
  } catch {}
}

async function syncLocalSpec() {
  const bundled = await readBundledSpec();
  const nextSpec = isValidSpec(bundled?.spec) ? bundled.spec : LOCAL_SPEC;
  const now = Date.now();
  await chrome.storage.local.set({
    otaSpec: nextSpec,
    otaMeta: {
      lastCheck: now,
      lastSuccess: now,
      latestVersion: bundled?.version || CURRENT_VERSION,
      hasNewVersion: false,
      releaseUrl: 'https://github.com/Ivan0967pro/DePatch/releases/latest',
      changelog: bundled?.changelog || '',
      specVersion: nextSpec.v || 2,
      status: 'synced',
      localOnly: true,
    },
  });
  await broadcastSpecUpdate(nextSpec);
  return {
    ok: true,
    currentVersion: CURRENT_VERSION,
    specVersion: nextSpec.v || 2,
    spec: nextSpec,
    status: 'synced',
  };
}

async function updateActionBadge(enabled = null) {
  try {
    if (!chrome.action) return;
    if (enabled === null) {
      const registered = await chrome.scripting.getRegisteredContentScripts({
        ids: REGISTRATION_IDS,
      });
      enabled = registered.length > 0;
    }
    if (!enabled) {
      await chrome.action.setBadgeText({ text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ color: '#6e6e7a' });
    } else {
      await chrome.action.setBadgeText({ text: 'ON' });
      await chrome.action.setBadgeBackgroundColor({ color: '#34c77b' });
    }
    if (typeof chrome.action.setBadgeTextColor === 'function') {
      await chrome.action.setBadgeTextColor({ color: '#ffffff' });
    }
  } catch {}
}

let registering = null;

async function ensureRegistered() {
  if (registering) return registering;
  registering = (async () => {
    try {
      const registered = await chrome.scripting.getRegisteredContentScripts({
        ids: REGISTRATION_IDS,
      });
      if (registered.length === 0) {
        await chrome.scripting.registerContentScripts(REGISTRATIONS);
      }
      await updateActionBadge(true);
    } catch (err) {
      if (!String(err?.message).includes('Duplicate script ID')) {
        recordError({
          source: 'background',
          code: 'SCRIPT_REGISTRATION_FAILED',
          message: err?.message || 'Failed to register content script',
          stack: err?.stack || '',
        });
      }
    } finally {
      registering = null;
    }
  })();
  return registering;
}

chrome.runtime.onInstalled.addListener(async () => {
  await syncLocalSpec();
  await ensureRegistered();
  await appendFlowLog({
    level: 'info',
    code: 'EXT_INSTALLED',
    msg: `Расширение DePatch Flow v${CURRENT_VERSION} подключено в Chrome`,
  });
});

chrome.runtime.onStartup.addListener(async () => {
  await syncLocalSpec();
  await ensureRegistered();
  await appendFlowLog({
    level: 'info',
    code: 'EXT_STARTUP',
    msg: 'Chrome запущен, перехватчик активен',
  });
});

ensureRegistered();
syncLocalSpec();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return;

  if (message?.type === 'getSpec') {
    getActiveSpec().then((spec) => sendResponse({ ok: true, spec }));
    return true;
  }

  if (message?.type === 'flowLog' && message.entry) {
    appendFlowLog(message.entry)
      .then((logs) => sendResponse({ ok: true, count: logs.length }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message?.type === 'getFlowLogs') {
    chrome.storage.local
      .get([FLOW_LOGS_KEY])
      .then((data) => sendResponse({
        ok: true,
        logs: Array.isArray(data?.[FLOW_LOGS_KEY]) ? data[FLOW_LOGS_KEY] : [],
      }))
      .catch((err) => sendResponse({ ok: false, logs: [], error: err.message }));
    return true;
  }

  if (message?.type === 'clearFlowLogs') {
    chrome.storage.local
      .set({ [FLOW_LOGS_KEY]: [] })
      .then(() => sendResponse({ ok: true }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message?.type === 'checkOtaUpdate') {
    syncLocalSpec()
      .then((result) => sendResponse(result))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message?.type === 'getOtaStatus') {
    (async () => {
      const currentSpec = await getActiveSpec();
      const storage = await chrome.storage.local.get(['otaMeta']);
      sendResponse({
        ok: true,
        currentVersion: CURRENT_VERSION,
        spec: currentSpec,
        meta: storage.otaMeta || null,
      });
    })().catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message?.type === 'reportError' && message.error) {
    recordError(message.error)
      .then((errors) => sendResponse({ ok: true, count: errors.length }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message?.type === 'getErrorLogs') {
    chrome.storage.local
      .get([ERROR_STORAGE_KEY])
      .then((data) => sendResponse({
        ok: true,
        errors: Array.isArray(data?.[ERROR_STORAGE_KEY]) ? data[ERROR_STORAGE_KEY] : [],
      }))
      .catch((err) => sendResponse({ ok: false, error: err.message, errors: [] }));
    return true;
  }

  if (message?.type === 'clearErrorLogs') {
    chrome.storage.local
      .remove([ERROR_STORAGE_KEY])
      .then(() => sendResponse({ ok: true }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (!sender.tab && message?.type === 'setEnabled') {
    (async () => {
      const registered = await chrome.scripting.getRegisteredContentScripts({
        ids: REGISTRATION_IDS,
      });
      if (message.enabled && registered.length === 0) {
        await chrome.scripting.registerContentScripts(REGISTRATIONS);
        await appendFlowLog({ level: 'info', code: 'TOGGLE_ON', msg: 'Перехватчик включён пользователем' });
      } else if (!message.enabled && registered.length > 0) {
        await chrome.scripting.unregisterContentScripts({
          ids: REGISTRATION_IDS,
        });
        await appendFlowLog({ level: 'warn', code: 'TOGGLE_OFF', msg: 'Перехватчик выключен пользователем' });
      }
      await updateActionBadge(message.enabled);
      sendResponse({ ok: true });
    })().catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
});
