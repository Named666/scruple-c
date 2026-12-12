// Executed as an async function by the test-only build of the GTK host.
// No extra browser automation or JS runtime is involved.
const wait = async (label, check) => {
  for (let i = 0; i < 120; i++) {
    const value = check();
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 35));
  }
  throw new Error(label + ': ' + document.body.innerText.slice(-800));
};
const text = string => document.body.innerText.includes(string);
const heading = string => [...document.querySelectorAll('h1,h2,h3')].find(element => element.textContent === string);
// Each label also contains an aria-hidden numeric shortcut. Target the
// route itself, and require the expected heading after navigating.
const click = async (path, title) => {
  const link = await wait(path, () => document.querySelector(`nav a[href="${path}"]`));
  link.click();
  await wait(title, () => location.pathname === path && heading(title));
};
const lookUp = async (kind, value) => {
  const form = await wait('search form', () => document.querySelector('form.search'));
  form.elements.kind.value = kind;
  form.elements.value.value = value;
  form.querySelector('button[type=submit]').click();
};

await wait('native injection', () => window.scrupleDesktop === true && typeof window.external.invoke === 'function');
await wait('overview', () => heading('Overview') && text('DEVNET'));
await click('/node', 'Node & peers');
await wait('peers via IPC', () => text('The node reports no connected peers.'));
await click('/explorer', 'Explorer');
await wait('headers via IPC', () => heading('Recent headers'));
await lookUp('block', '0');
await wait('genesis via IPC', () => heading('Block 0'));
const coinbase = await wait('genesis coinbase', () =>
  [...document.querySelectorAll('button')].find(el => /^[a-f0-9]{64}$/i.test(el.textContent)));
coinbase.click();
await wait('indexed transaction via IPC', () =>
  heading('Transaction details') && text('Coinbase transaction: no previous outputs.') && text('xsl1:'));
await lookUp('transaction', '0'.repeat(64));
await wait('missing transaction', () => document.querySelector('[role=alert]')?.textContent.includes('Transaction not found.'));
await click('/mempool', 'Mempool');
await wait('mempool via IPC', () => text('The node reports an empty mempool.'));
await click('/visualizer', 'Visualizer');
await wait('difficulty via IPC', () => heading('Network difficulty & implied hashrate') &&
  document.querySelector('svg[aria-label="History and next projected mining difficulty"]') &&
  text('Validated blocks 0–0'));
await click('/wallet', 'Wallet');
await wait('wallet gate', () => heading('Wallet not available in this build'));
const theme = await wait('theme', () =>
  [...document.querySelectorAll('button')].find(el => el.textContent.trim() === 'Light appearance' ||
    el.getAttribute('aria-label') === 'Light appearance'));
theme.click();
await wait('light theme', () => document.documentElement.dataset.theme === 'light');
if (performance.getEntriesByType('resource').some(e => new URL(e.name).pathname === '/api/node')) {
  throw new Error('Native mode attempted browser RPC, not IPC');
}
return 'Scruple native GUI smoke passed';
