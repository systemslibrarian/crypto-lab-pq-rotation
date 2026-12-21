import { readFileSync, writeFileSync } from 'node:fs';
import { READINGS, citation } from '../src/reading.ts';

const items = READINGS.map((item) => `- **${item.label}.** ${citation(item)} [doi:${item.doi}](https://doi.org/${item.doi}). ${item.note}`).join('\n');
const file = new URL('../README.md', import.meta.url);
const before = readFileSync(file, 'utf8');
const start = '<!-- BEGIN GENERATED FURTHER READING -->';
const end = '<!-- END GENERATED FURTHER READING -->';
if (!before.includes(start) || !before.includes(end)) throw new Error('Missing reading markers');
const after = before.slice(0, before.indexOf(start)) + `${start}\n\n${items}\n\n${end}` + before.slice(before.indexOf(end) + end.length);
if (process.argv[2] === 'write') writeFileSync(file, after);
else if (before !== after) throw new Error('Reading list is stale; run npm run reading:write');
console.log('README reading list matches the page data.');
