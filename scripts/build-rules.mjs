// Regenerates src/rules/tracking-params.json from src/lib/tracking-params.js.
//   node scripts/build-rules.mjs
import { writeFileSync } from 'node:fs';
import { buildTrackingRules } from '../src/lib/tracking-params.js';

const out = new URL('../src/rules/tracking-params.json', import.meta.url);
writeFileSync(out, `${JSON.stringify(buildTrackingRules())}\n`);
console.log('wrote src/rules/tracking-params.json');
