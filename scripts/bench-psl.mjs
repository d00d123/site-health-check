#!/usr/bin/env node
// Cost of the Public Suffix List data that every page loads (twice: once for the
// isolated content scripts, once for the MAIN world).
//   node scripts/bench-psl.mjs [file]     default: src/lib/psl.js
// Each run compiles the script in a fresh V8 context, like a new page would.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
const src = readFileSync(process.argv[2] ?? new URL("../src/lib/psl.js", import.meta.url), 'utf8');
const N = 50, load = [], first = [], hot = [];
for (let i = 0; i < N; i++) {
  const ctx = vm.createContext({});
  let t = performance.now();
  new vm.Script(src, { filename: `psl-${i}.js` }).runInContext(ctx); // fresh compile each time, like a new page
  load.push(performance.now() - t);
  t = performance.now(); ctx.__shcPSL.registrable('a.b.evil.onrender.com'); first.push(performance.now() - t);
  t = performance.now(); for (let j = 0; j < 1000; j++) ctx.__shcPSL.registrable(`x${j}.shop.example.co.uk`); hot.push((performance.now() - t) / 1000);
}
const med = (a) => a.sort((x, y) => x - y)[a.length >> 1];
const p95 = (a) => a.sort((x, y) => x - y)[Math.floor(a.length * 0.95)];
console.log(JSON.stringify({ bytes: src.length, loadMs: { median: med(load).toFixed(2), p95: p95(load).toFixed(2) },
  firstLookupMs: { median: med(first).toFixed(2), p95: p95(first).toFixed(2) }, lookupUs: (med(hot) * 1000).toFixed(2) }));
