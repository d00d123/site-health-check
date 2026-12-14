import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assessDownload, baseName, extensionsOf, visibleName, parseSource } from '../src/lib/download-risk.js';

const ids = (r) => r.reasons.map((x) => x.id);

test('baseName handles Windows and POSIX paths', () => {
  assert.equal(baseName('/Users/me/Downloads/setup.exe'), 'setup.exe');
  assert.equal(baseName('C:\\Users\\me\\Downloads\\setup.exe'), 'setup.exe');
  assert.equal(baseName('plain.txt'), 'plain.txt');
  assert.equal(baseName(undefined), '');
});

test('extensionsOf ignores trailing dots/spaces and padding', () => {
  assert.deepEqual(extensionsOf('Invoice.PDF.exe'), ['pdf', 'exe']);
  assert.deepEqual(extensionsOf('setup.exe. . '), ['exe']);
  assert.deepEqual(extensionsOf('invoice.pdf          .exe'), ['pdf', 'exe']);
  assert.deepEqual(extensionsOf('README'), []);
});

test('visibleName reveals bidi and control characters', () => {
  assert.equal(visibleName('invoice\u202Efdp.exe'), 'invoice[U+202E]fdp.exe');
  assert.equal(visibleName('normal.pdf'), 'normal.pdf');
});

test('ordinary downloads are low risk', () => {
  for (const d of [
    { filename: '/tmp/photo.jpg', url: 'https://example.com/photo.jpg', mime: 'image/jpeg' },
    { filename: 'report.pdf', url: 'https://example.com/r.pdf', referrer: 'https://example.com/' },
    { filename: 'data.zip', url: 'https://github.com/x/y/archive/main.zip' },
    { filename: 'notes.docx', url: 'https://www.paypal.com/statement.docx' },
    { filename: 'dev.png', url: 'http://localhost:8765/dev.png' },
  ]) {
    const r = assessDownload(d);
    assert.equal(r.level, 'low', `${d.filename}: ${ids(r)}`);
    assert.equal(r.risky, false);
  }
});

test('executables and installers are flagged', () => {
  for (const name of ['setup.exe', 'Install.MSI', 'run.bat', 'x.ps1', 'a.vbs', 'b.js', 'c.hta', 'app.jar', 'app.apk', 'App.dmg', 'a.pkg', 'disk.iso', 'shortcut.lnk', 'tweak.reg', 'scr.scr']) {
    const r = assessDownload({ filename: name, url: 'https://example.com/' + name });
    assert.equal(r.level, 'medium', name);
    assert.deepEqual(ids(r), ['executable'], name);
  }
});

test('macro-enabled Office files are flagged', () => {
  for (const name of ['q3.docm', 'budget.xlsm', 'deck.pptm']) {
    assert.deepEqual(ids(assessDownload({ filename: name, url: 'https://example.com/' + name })), ['macro'], name);
  }
});

test('double extensions are high risk', () => {
  const r = assessDownload({ filename: 'invoice.pdf.exe', url: 'https://example.com/invoice.pdf.exe' });
  assert.equal(r.level, 'high');
  assert.deepEqual(ids(r), ['double-extension']);
  assert.equal(assessDownload({ filename: 'scan.jpg      .scr' }).level, 'high');
  // Version numbers are not decoys.
  assert.equal(assessDownload({ filename: 'tool-1.2.exe' }).level, 'medium');
});

test('right-to-left override in the name is high risk', () => {
  const r = assessDownload({ filename: 'invoice\u202Egpj.exe' });
  assert.equal(r.level, 'high');
  assert.ok(ids(r).includes('rtl-override'));
  assert.equal(r.displayName, 'invoice[U+202E]gpj.exe');
  assert.equal(r.extension, 'exe');
});

test('executable MIME behind a harmless name is high risk', () => {
  const r = assessDownload({ filename: 'report.pdf', mime: 'application/x-msdownload', url: 'https://example.com/report.pdf' });
  assert.equal(r.level, 'high');
  assert.deepEqual(ids(r), ['mime-mismatch']);
  assert.deepEqual(ids(assessDownload({ filename: 'download', mime: 'application/x-msdownload; charset=binary' })), ['executable-mime']);
  assert.equal(assessDownload({ filename: 'a.bin2', mime: 'application/octet-stream' }).level, 'low');
});

test('lookalike source or referrer is high risk, unless trusted', () => {
  const r = assessDownload({ filename: 'statement.zip', url: 'https://cdn.example.com/s.zip', referrer: 'https://paypa1.com/login' });
  assert.equal(r.level, 'high');
  assert.deepEqual(ids(r), ['lookalike-source']);
  assert.equal(r.referrerHost, 'paypa1.com');
  assert.equal(assessDownload({ filename: 'statement.zip', referrer: 'https://paypa1.com/', trusted: ['paypa1.com'] }).level, 'low');
  // Brand used in a hyphenated name is a warning-level match -> medium.
  assert.equal(assessDownload({ filename: 'a.zip', url: 'https://secure-paypal-login.com/a.zip' }).level, 'medium');
});

test('blob: downloads are attributed to the page that created them', () => {
  assert.equal(parseSource('blob:https://paypal.com.verify.xyz/1234-5678').hostname, 'paypal.com.verify.xyz');
  const r = assessDownload({ filename: 'a.zip', url: 'blob:https://paypal.com.verify.xyz/1234' });
  assert.equal(r.level, 'high');
  assert.equal(r.sourceHost, 'paypal.com.verify.xyz');
  assert.equal(assessDownload({ filename: 'a.csv', url: 'data:text/csv,a,b' }).level, 'low');
});

test('http downloads are flagged, local ones are not', () => {
  assert.deepEqual(ids(assessDownload({ filename: 'a.png', url: 'http://example.com/a.png' })), ['insecure']);
  assert.equal(assessDownload({ filename: 'a.png', url: 'http://127.0.0.1/a.png' }).level, 'low');
});

test('falls back to the URL path when the file name is not known yet', () => {
  const r = assessDownload({ filename: '', url: 'https://example.com/files/Setup%20Wizard.exe?x=1' });
  assert.equal(r.name, 'Setup Wizard.exe');
  assert.equal(r.level, 'medium');
  assert.equal(assessDownload({}).level, 'low');
});

test('shouldPause: everyday installers are not interrupted by default', async () => {
  const { assessDownload, shouldPause } = await import('../src/lib/download-risk.js');
  const dmg = assessDownload({ filename: '/Users/me/Downloads/Firefox.dmg', url: 'https://download.mozilla.org/firefox.dmg' });
  assert.equal(dmg.level, 'medium');
  assert.equal(shouldPause(dmg), false);
  assert.equal(shouldPause(dmg, { strict: true }), true);
  const httpExe = assessDownload({ filename: 'setup.exe', url: 'http://files.example.net/setup.exe' });
  assert.equal(shouldPause(httpExe), true, 'two warning signs: installer + no encryption');
  const fake = assessDownload({ filename: 'invoice.pdf.exe', url: 'https://example.net/invoice.pdf.exe' });
  assert.equal(shouldPause(fake), true);
  assert.equal(shouldPause(assessDownload({ filename: 'photo.jpg', url: 'https://example.net/photo.jpg' })), false);
});
