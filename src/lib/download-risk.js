// Download risk: decides whether a download looks dangerous enough to pause
// and ask the user first. Looks at the file name, MIME type, the download URL
// and the page it came from. Pure functions only (no browser APIs).
import { analyzeDomain, isLocalHost, registrableDomain, toUnicodeHost } from './domain.js';

// File types that run code or install software when opened.
export const EXECUTABLE_EXTENSIONS = new Set([
  // Windows programs, installers and scripts
  'exe', 'msi', 'msp', 'msix', 'msixbundle', 'appx', 'appxbundle', 'scr', 'pif', 'com', 'cpl', 'dll',
  'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'msc',
  'lnk', 'url', 'scf', 'inf', 'reg', 'chm', 'gadget', 'application', 'appref-ms', 'xll',
  // Cross-platform
  'jar', 'py', 'pyw',
  // macOS / Linux
  'dmg', 'pkg', 'mpkg', 'app', 'command', 'workflow', 'sh', 'run', 'bin', 'deb', 'rpm', 'appimage',
  // Disk images (can hide executables from some scanners)
  'iso', 'img', 'vhd', 'vhdx',
  // Mobile
  'apk', 'xapk', 'apks', 'aab', 'ipa',
]);

// Office files that can carry macros.
const MACRO_EXTENSIONS = new Set([
  'docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'xlsb', 'pptm', 'potm', 'ppsm', 'ppam', 'sldm',
]);

// Harmless-looking types that attackers put before a real extension: "invoice.pdf.exe".
// .7z.exe and .rar.exe are left out: that is how self-extracting archives are named (PortableGit-….7z.exe).
const DECOY_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'rtf', 'txt', 'csv',
  'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'heic', 'svg',
  'mp3', 'mp4', 'm4a', 'mov', 'avi', 'mkv', 'wav', 'zip', 'html', 'htm', 'eml',
]);

// MIME types that only executables use. Generic ones like application/octet-stream are ignored.
const EXECUTABLE_MIME = new Set([
  'application/x-msdownload', 'application/x-msdos-program', 'application/x-ms-installer',
  'application/x-msi', 'application/x-ms-shortcut', 'application/vnd.microsoft.portable-executable',
  'application/x-dosexec', 'application/x-executable', 'application/hta', 'application/x-bat',
  'application/java-archive', 'application/x-java-archive', 'application/vnd.android.package-archive',
  'application/x-apple-diskimage', 'application/x-newton-compatible-pkg', 'application/x-sh',
  'application/x-shellscript', 'application/x-iso9660-image',
]);

// Bidirectional-text controls: U+202E (right-to-left override) can make
// "invoice\u202Efdp.exe" display as "invoiceexe.pdf".
const BIDI_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const BIDI_OR_CONTROL_RE = /[\u0000-\u001F\u007F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

/** Last path segment of a local path or URL path ("C:\\x\\a.exe" -> "a.exe"). */
export function baseName(path) {
  const s = String(path ?? '');
  return s.slice(Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\')) + 1);
}

/** File name to show the user: invisible and direction-changing characters are made visible. */
export function visibleName(name) {
  return String(name ?? '').replace(BIDI_OR_CONTROL_RE,
    (ch) => `[U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
}

/**
 * Lower-case extensions of a file name, in order: "Invoice.PDF .exe." -> ["pdf", "exe"].
 * Trailing dots and spaces are dropped (Windows ignores them, so "a.exe." runs as a.exe).
 */
export function extensionsOf(name) {
  const clean = String(name ?? '').replace(BIDI_OR_CONTROL_RE, '').replace(/[.\s]+$/, '');
  const parts = clean.split('.');
  if (parts.length < 2) return [];
  return parts.slice(1).map((p) => p.trim().toLowerCase()).filter((p) => /^[a-z0-9-]{1,12}$/.test(p));
}

/** Name from the URL's path, used before the browser has picked the final file name. */
function nameFromUrl(u) {
  if (!u || !/^https?:$/.test(u.protocol)) return '';
  try { return decodeURIComponent(baseName(u.pathname)); } catch { return baseName(u.pathname); }
}

/** Parses a download URL. blob: URLs are unwrapped to the page origin that made them. */
export function parseSource(raw) {
  if (!raw) return null;
  let u;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol === 'blob:') {
    try { u = new URL(u.pathname); } catch { return null; }
  }
  return u;
}

/**
 * Assess a download.
 * @param {{ filename?: string, url?: string, finalUrl?: string, referrer?: string, mime?: string, trusted?: string[] }} d
 * @returns {{ level: 'high'|'medium'|'low', risky: boolean, name: string, displayName: string,
 *   extension: string, sourceHost: string|null, referrerHost: string|null,
 *   reasons: { id: string, severity: 'high'|'medium', label: string, detail: string }[] }}
 */
export function assessDownload({ filename = '', url = '', finalUrl = '', referrer = '', mime = '', trusted = [] } = {}) {
  const source = parseSource(finalUrl || url);
  const ref = parseSource(referrer);
  const name = baseName(filename) || nameFromUrl(source) || '';
  const exts = extensionsOf(name);
  const ext = exts.at(-1) ?? '';
  const mimeType = String(mime ?? '').toLowerCase().split(';')[0].trim();
  const reasons = [];
  const add = (id, severity, label, detail) => reasons.push({ id, severity, label, detail });

  if (BIDI_RE.test(name)) {
    add('rtl-override', 'high', 'Disguised file name',
      'The name contains a hidden character that flips the order of the letters, so the real file type is hidden. ' +
      `Its real name is "${visibleName(name)}".`);
  }

  const decoy = exts.length >= 2 ? exts.at(-2) : null;
  const isExecutable = EXECUTABLE_EXTENSIONS.has(ext);
  if (isExecutable && decoy && DECOY_EXTENSIONS.has(decoy)) {
    add('double-extension', 'high', 'Fake file type',
      `It looks like a .${decoy} file, but it is really a .${ext} program that runs when you open it.`);
  } else if (isExecutable) {
    add('executable', 'medium', `Program or installer (.${ext})`,
      'This kind of file can run code on your computer. Only open it if you trust the site and expected this download.');
  } else if (MACRO_EXTENSIONS.has(ext)) {
    add('macro', 'medium', `Office file with macros (.${ext})`,
      'Macros are small programs inside the document. Never click "Enable content" unless you trust the sender.');
  }

  if (EXECUTABLE_MIME.has(mimeType) && !isExecutable) {
    if (ext && !EXECUTABLE_EXTENSIONS.has(ext)) {
      add('mime-mismatch', 'high', 'File type doesn\'t match its name',
        `It is named like a .${ext} file, but the server says it is a program (${mimeType}).`);
    } else {
      add('executable-mime', 'medium', 'Program or installer',
        `The server says this file is a program (${mimeType}), which can run code on your computer.`);
    }
  }

  // Where it came from: the download URL itself, and the page that linked to it.
  const isTrusted = (u) => trusted.includes(registrableDomain(u.hostname));
  const seen = new Set();
  for (const [u, role] of [[source, 'download link'], [ref, 'page you downloaded from']]) {
    if (!u || !/^https?:$/.test(u.protocol) || isTrusted(u)) continue;
    for (const c of analyzeDomain(u.href)) {
      if (!['lookalike', 'url-userinfo'].includes(c.id) || c.status === 'pass' || c.status === 'info') continue;
      const host = toUnicodeHost(u.hostname);
      if (seen.has(`${c.id}:${host}`)) continue;
      seen.add(`${c.id}:${host}`);
      add(c.id === 'lookalike' ? 'lookalike-source' : 'userinfo-source', c.status === 'fail' ? 'high' : 'medium',
        `Suspicious ${role}`, c.detail);
    }
  }

  if (source?.protocol === 'http:' && !isLocalHost(source.hostname)) {
    add('insecure', 'medium', 'Downloaded without encryption',
      'This file came over plain HTTP, so someone on the same network could have swapped it for something else.');
  }

  const level = reasons.some((r) => r.severity === 'high') ? 'high' : reasons.length ? 'medium' : 'low';
  // `risky` means "worth noting"; whether to actually interrupt is decided by shouldPause().
  return {
    level,
    risky: level !== 'low',
    name,
    displayName: visibleName(name),
    extension: ext,
    sourceHost: source && source.hostname ? source.hostname : null,
    referrerHost: ref && ref.hostname ? ref.hostname : null,
    reasons,
  };
}

/**
 * Whether to pause a download and ask the user. Ordinary installers (.dmg, .exe
 * from a normal HTTPS site) are everyday downloads, so by default we only
 * interrupt high-risk files, or medium-risk ones with two independent warning
 * signs (e.g. an installer over plain HTTP). `strict` pauses every risky file.
 */
export function shouldPause(risk, { strict = false } = {}) {
  if (!risk?.risky) return false;
  if (risk.level === 'high' || strict) return true;
  return new Set(risk.reasons.map((r) => r.id)).size >= 2;
}
