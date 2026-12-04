// Opens the onboarding page (src/welcome/welcome.html) once, on first install.
export function register(_ctx) {
  chrome.runtime.onInstalled.addListener(({ reason }) => {
    if (reason !== 'install') return;
    chrome.tabs.create({ url: chrome.runtime.getURL('src/welcome/welcome.html') }).catch(() => {});
  });
}
