import { cpSync, mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { deps } from './deps.mjs';
const root = fileURLToPath(new URL('.', import.meta.url));
for (const { name, repo, commit } of deps) {
  if (readFileSync(join(root, 'vendor', name, 'UPSTREAM'), 'utf8') !== repo + '\n' + commit + '\n') {
    throw new Error('Unexpected ' + name + ' dependency. Run npm run deps.');
  }
}
mkdirSync(join(root, 'dist'), { recursive: true });
for (const p of ['index.html', 'style.css', 'src', 'vendor']) {
  cpSync(join(root, p), join(root, 'dist', p), { recursive: true });
}
console.log('Static GUI built into gui/dist; run npm start to serve on loopback.');
