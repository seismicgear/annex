// Copies non-TypeScript source assets (JSON schemas, templates) into dist byte-for-byte.
// tsc re-serializes imported JSON when it emits it; pinned contracts must ship unchanged.
import { copyFileSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve, dirname } from 'node:path';

const root = resolve(process.cwd(), 'src');
const out = resolve(process.cwd(), 'dist');
const walk = (dir) => readdirSync(dir).flatMap((name) => {
  const file = join(dir, name);
  return statSync(file).isDirectory() ? walk(file) : [file];
});
for (const file of walk(root)) {
  if (file.endsWith('.ts')) continue;
  const target = join(out, relative(root, file));
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(file, target);
}
