import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('.', import.meta.url));
export const deps = [
  { name: 'basedom', repo: 'https://github.com/Named666/BaseDOM.git', commit: '39a1ef5987f6b21ff8041511d15f920f6106d6dc', files: p => readdirSync(p).filter(f => f.endsWith('.js') || f === 'package.json') },
  { name: 'crossweb', repo: 'https://github.com/Named666/crossweb.git', commit: 'b61b77d21373c381ec9a9d5df38614fb79041207', files: () => ['src/plugins/ipc/ipc.js', 'LICENSE'] },
];

function exportPinned(dep) {
  const temp = mkdtempSync(join(tmpdir(), 'scruple-gui-dependency-'));
  const git = (...args) => execFileSync('git', ['-C', temp, ...args], { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' }).trim();
  try {
    git('init', '--quiet');
    git('fetch', '--quiet', '--depth=1', dep.repo, dep.commit);
    if (git('rev-parse', 'FETCH_HEAD') !== dep.commit) throw new Error('Dependency pin mismatch');
    git('checkout', '--quiet', '--detach', 'FETCH_HEAD');
    const dest = join(root, 'vendor', dep.name);
    mkdirSync(dest, { recursive: true });
    for (const f of dep.files(temp)) copyFileSync(join(temp, f), join(dest, f.split('/').at(-1)));
    writeFileSync(join(dest, 'UPSTREAM'), dep.repo + '\n' + dep.commit + '\n');
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  for (const dep of deps) exportPinned(dep);
}
