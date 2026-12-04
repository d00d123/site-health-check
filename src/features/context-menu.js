// Right-click "Check this link": opens the Security Toolkit (src/toolkit/toolkit.html)
// to show where a link really goes, with its verdict and lookups.
import { toolkitPath } from '../lib/lookups.js';

const MENU_ID = 'shc-check-link';
const INVESTIGATE_ID = 'shc-investigate';
const TOOLKIT_ID = 'shc-open-toolkit';
const MAX_URL_LENGTH = 32768; // data: links can be huge; the page only needs the start

export function register() {
  chrome.runtime.onInstalled.addListener(() => {
    // Menus persist across browser restarts, so (re)create on install/update only.
    // Remove just our own item rather than calling removeAll(), so menu items
    // created by other feature modules aren't wiped.
    chrome.contextMenus.remove(MENU_ID, () => {
      void chrome.runtime.lastError; // fine: it didn't exist yet
      chrome.contextMenus.create({ id: MENU_ID, title: 'Check this link', contexts: ['link'] }, () => {
        void chrome.runtime.lastError;
      });
    });
    chrome.contextMenus.remove(TOOLKIT_ID, () => {
      void chrome.runtime.lastError;
      chrome.contextMenus.create({ id: TOOLKIT_ID, title: 'Open Security Toolkit', contexts: ['action'] }, () => {
        void chrome.runtime.lastError;
      });
    });
    chrome.contextMenus.remove(INVESTIGATE_ID, () => {
      void chrome.runtime.lastError;
      chrome.contextMenus.create({ id: INVESTIGATE_ID, title: 'Investigate "%s" in Security Toolkit', contexts: ['selection'] }, () => {
        void chrome.runtime.lastError;
      });
    });
  });

  chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === TOOLKIT_ID) {
      let host = '';
      try { host = /^https?:$/.test(new URL(tab?.url ?? '').protocol) ? new URL(tab.url).hostname : ''; } catch { /* not a website */ }
      chrome.tabs.create({ url: chrome.runtime.getURL(toolkitPath(host)) }).catch(() => {});
      return;
    }
    if (info.menuItemId === INVESTIGATE_ID && info.selectionText) {
      chrome.tabs.create({ url: chrome.runtime.getURL(toolkitPath(String(info.selectionText).trim().slice(0, 2000))) }).catch(() => {});
      return;
    }
    if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
    openLinkCheck(String(info.linkUrl).slice(0, MAX_URL_LENGTH), tab).catch(() => {});
  });
}

async function openLinkCheck(linkUrl, tab) {
  // The Security Toolkit does the checking: verdict, unwrapping, lookups and shortener reveal.
  const url = chrome.runtime.getURL(toolkitPath(linkUrl));
  await chrome.tabs.create({ url, ...(tab?.index != null ? { index: tab.index + 1, openerTabId: tab.id } : {}) });
}
