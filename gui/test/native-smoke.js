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
const height = await wait('validated height', () => {
  const metric = [...document.querySelectorAll('.metric')].find(el =>
    el.querySelector('.eyebrow')?.textContent === 'Validated height');
  const shown = metric?.querySelector('.metric-value')?.textContent.replaceAll(',', '');
  return /^[0-9]+$/.test(shown ?? '') ? { tip: Number(shown) } : null;
});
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
// Managed devnet starts at genesis; the wallet-rescan fixture mines one block
// on each external daemon first. Verify the chart against the observed tip.
await wait('difficulty via IPC', () => {
  const chart = document.querySelector('figure.difficulty-chart');
  const caption = chart?.querySelector('figcaption')?.textContent;
  const lastHeight = document.querySelector('tbody tr:last-child td')?.textContent.replaceAll(',', '');
  return heading('Network difficulty & implied hashrate') &&
    chart?.querySelector('svg[aria-label="History and next projected mining difficulty"]') &&
    caption?.includes(`–${height.tip} · dashed: next block #${height.tip + 1}`) &&
    lastHeight === String(height.tip) && heading('Block interval cadence') &&
    text('RandomX epoch') &&
    (height.tip === 0 ? text('Need at least two blocks for cadence.') :
      document.querySelector('svg[aria-label="Recent block intervals with a 300-second target"] rect'));
});
const supply = await wait('supply control', () =>
  [...document.querySelectorAll('button')].find(el => el.textContent === 'Show supply analytics'));
supply.click();
await wait('supply result via typed IPC', () => {
  if (typeof expectSupply === 'undefined') return heading('On-chain address rich list (top 15)') ||
    text('Supply analytics unavailable:');
  if (!expectSupply) return text('Supply analytics unavailable:') && !document.querySelector('.supply-chart');
  if (!heading('On-chain address rich list (top 15)')) return false;
  if (height.tip === 0) return text('No UTXOs indexed yet.');
  return height.tip === 2 && document.querySelectorAll('.supply-chart svg rect').length === 2 &&
    [...document.querySelectorAll('.supply-panel .metric-value')].some(el => el.textContent === '2 XSL') &&
    [...document.querySelectorAll('.supply-panel tbody tr')].length === 2 &&
    text('xsl1:' + '1'.repeat(64)) && text('Solo Block');
});
const hideSupply = await wait('hide supply control', () =>
  [...document.querySelectorAll('button')].find(el => el.textContent === 'Hide supply analytics'));
hideSupply.click();
await wait('supply closes', () => !heading('On-chain address rich list (top 15)'));
const rankings = await wait('miner rankings control', () =>
  [...document.querySelectorAll('button')].find(el => el.textContent === 'Show miner rankings'));
rankings.click();
await wait('miner rankings via typed IPC', () => {
  if (typeof expectSupply === 'undefined') return text('No recent non-genesis block bodies are available.') ||
    document.querySelector('.dominance-panel progress') || text('Miner rankings unavailable:');
  if (!expectSupply) return text('Miner rankings unavailable:') && !document.querySelector('.dominance-panel progress');
  if (height.tip === 0) return text('No recent non-genesis block bodies are available.');
  const rows = [...document.querySelectorAll('.dominance-panel tbody tr')];
  return height.tip === 2 && text('Last 2 blocks · 2 unique addresses') && rows.length === 2 &&
    rows.every(row => row.querySelector('progress')?.value === 1 &&
      row.querySelector('progress')?.max === 2 && row.textContent.includes('50%'));
});
const hideRankings = await wait('hide miner rankings control', () =>
  [...document.querySelectorAll('button')].find(el => el.textContent === 'Hide miner rankings'));
hideRankings.click();
await wait('miner rankings closes', () => !document.querySelector('.dominance-panel progress'));
await click('/multisig', 'Multisig');
// Public-only key from a disposable wallet generated by the pinned Rust release;
// the temporary wallet was deleted. Do not send funds to this fixture address.
const vaultKey = 'd650aaab6cacbfa72a7c8d660d5ed87b497274edb7aa9351a1e222f6474788cd7cb2f511fd53cc462edcba3c53124bc270838c062b57e431ee8c735f0314864a515d2973f6bdc39d38c2fac9b441babaf32904';
const vaultAddress = 'dxsl1z6uflh23hy8ex706j5t77ejuwpeu2lmmeg5lfs3tm2m3lxyygcgpqgvwrsn';
const vaultForm = await wait('vault form', () => document.querySelector('form.vault-form'));
vaultForm.querySelector('#vault-network').value = 'devnet';
vaultForm.querySelector('#vault-threshold').value = '1';
const vaultKeys = vaultForm.querySelector('#vault-keys');
vaultKeys.value = '# disposable public fixture\n' + vaultKey;
vaultForm.requestSubmit();
await wait('vault derives exact Rust address', () => text(vaultAddress) && text('Vault security code'));
vaultKeys.value = 'f'.repeat(166);
vaultKeys.dispatchEvent(new Event('input', { bubbles: true }));
await wait('stale vault hidden on edit', () => !text(vaultAddress));
vaultForm.requestSubmit();
await wait('bad curve rejected', () => document.querySelector('[role=alert]')?.textContent.includes('not a valid SQIsign'));
await click('/node', 'Node & peers');
await click('/multisig', 'Multisig');
await wait('multisig fields reset on leaving', () => document.querySelector('#vault-keys')?.value === '');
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
