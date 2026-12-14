#!/usr/bin/env node
// Builds unpacked extensions for each browser (no dependencies):
//   dist/chrome/   — Chrome, Brave, Edge (load unpacked / Chrome Web Store)
//   dist/firefox/  — Firefox 128+ (about:debugging / addons.mozilla.org)
//
// Usage: node scripts/build.mjs [--target chrome|firefox] [--zip]
//   --zip  also writes dist/site-health-check-<target>.zip (needs the `zip` command)
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { toFirefoxManifest } from './manifest-firefox.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(ROOT, 'dist');
const NAME = 'site-health-check';
const TARGETS = ['chrome', 'firefox'];
const COPY = ['src', 'icons'];

// Not shipped: tests, demo pages (popup's demo-report.js is only loaded when the
// popup is opened as a plain web page), and OS junk.
const EXCLUDE_NAMES = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini', 'test', 'tests', '__tests__', 'demo', 'node_modules']);
const EXCLUDE_RE = [/\.test\.m?js$/, /\.spec\.m?js$/, /(^|[-_.])demo([-_.]|$)/i, /~$/, /\.swp$/];

export function shouldCopy(path) {
  const name = basename(path);
  return !EXCLUDE_NAMES.has(name) && !EXCLUDE_RE.some((re) => re.test(name));
}

/** Every file the manifest points at, so a bad exclude can't ship a broken build. */
export function manifestFiles(m) {
  const files = new Set();
  const add = (f) => { if (typeof f === 'string' && f) files.add(f.split(/[?#]/)[0]); };
  add(m.background?.service_worker);
  (m.background?.scripts ?? []).forEach(add);
  add(m.background?.page);
  add(m.action?.default_popup);
  Object.values(m.action?.default_icon ?? {}).forEach(add);
  Object.values(m.icons ?? {}).forEach(add);
  add(m.options_page);
  add(m.options_ui?.page);
  for (const cs of m.content_scripts ?? []) [...(cs.js ?? []), ...(cs.css ?? [])].forEach(add);
  for (const war of m.web_accessible_resources ?? []) (war.resources ?? []).filter((r) => !r.includes('*')).forEach(add);
  return [...files];
}

function hasZip() {
  const r = spawnSync('zip', ['-v'], { stdio: 'ignore' });
  return r.status === 0;
}

function build(target, { zip }) {
  const out = join(DIST, target);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });

  for (const dir of COPY) {
    cpSync(join(ROOT, dir), join(out, dir), { recursive: true, filter: (src) => shouldCopy(src) });
  }

  const source = JSON.parse(readFileSync(join(ROOT, 'manifest.json'), 'utf8'));
  const manifest = target === 'firefox' ? toFirefoxManifest(source) : source;
  writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

  const missing = manifestFiles(manifest).filter((f) => !existsSync(join(out, f)) || !statSync(join(out, f)).isFile());
  if (missing.length) throw new Error(`${target}: manifest references missing files: ${missing.join(', ')}`);

  let line = `Built ${relative(ROOT, out)}/ (v${manifest.version})`;
  if (zip) {
    const file = join(DIST, `${NAME}-${target}.zip`);
    rmSync(file, { force: true });
    // Zip from inside the folder so manifest.json sits at the archive root (required by both stores).
    const r = spawnSync('zip', ['-r', '-X', '-q', file, '.'], { cwd: out, stdio: 'inherit' });
    if (r.status !== 0) throw new Error(`zip failed for ${target}`);
    line += ` -> ${relative(ROOT, file)}`;
  }
  console.log(line);
}

function main(argv) {
  const ti = argv.indexOf('--target');
  const targets = ti === -1 ? TARGETS : [argv[ti + 1]];
  if (!targets.every((t) => TARGETS.includes(t))) {
    console.error(`Unknown target. Use --target ${TARGETS.join('|')}`);
    process.exit(2);
  }
  let zip = argv.includes('--zip');
  if (zip && !hasZip()) {
    console.warn('`zip` not found; skipping archives (the unpacked folders are still built).');
    zip = false;
  }
  try {
    for (const t of targets) build(t, { zip });
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
