'use strict';

const SPEC_MESSAGE_TYPE = 'cfc-flow-spec';
const SPEC_REQUEST_TYPE = 'cfc-flow-spec-request';
const ERROR_REPORT_TYPE = 'cfc-flow-error';
const LOG_EVENT_TYPE = 'depatch-flow-log';
let cachedSpec;

async function getSpec() {
  if (cachedSpec !== undefined) return cachedSpec;
  try {
    const res = await chrome.runtime.sendMessage({ type: 'getSpec' });
    cachedSpec = res?.ok && res.spec ? res.spec : null;
  } catch {
    cachedSpec = null;
  }
  return cachedSpec;
}

function postSpecToWindow(spec) {
  window.postMessage({ type: SPEC_MESSAGE_TYPE, spec }, location.origin);
}

window.addEventListener('message', (event) => {
  if (event.source !== window) return;
  if (event.data?.type === SPEC_REQUEST_TYPE) {
    getSpec().then(postSpecToWindow);
    return;
  }
  if (event.data?.type === LOG_EVENT_TYPE && event.data.entry) {
    chrome.runtime.sendMessage({
      type: 'flowLog',
      entry: event.data.entry,
    }).catch(() => {});
    return;
  }
  if (event.data?.type === ERROR_REPORT_TYPE && event.data.error) {
    chrome.runtime.sendMessage({
      type: 'reportError',
      error: event.data.error,
    }).catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === 'cfc-flow-spec-update' && message.spec) {
    cachedSpec = message.spec;
    postSpecToWindow(message.spec);
  }
});

// Автовосстановление при попадании на /unsupported-country
if (typeof location !== 'undefined' && location.pathname.includes('/unsupported-country')) {
  getSpec().then((spec) => {
    if (spec) {
      chrome.runtime.sendMessage({
        type: 'flowLog',
        entry: {
          level: 'warn',
          code: 'REDIRECT_RECOVERY',
          msg: 'Обнаружен /unsupported-country — возврат на рабочий маршрут Flow',
        },
      }).catch(() => {});
      const cleanPath = location.pathname.replace(/\/unsupported-country\/?$/, '') || '/';
      const targetUrl = location.origin + cleanPath + location.search + location.hash;
      location.replace(targetUrl);
    }
  }).catch(() => {});
}

getSpec().then(postSpecToWindow);
