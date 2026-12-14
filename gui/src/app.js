import { createComponent, defineRoute, signal, startApp } from '../vendor/basedom/index.js';
import { readNode, hasNativeBridge, deriveVault } from './transport.js';
import { requestForSearch } from './contract.js';
import { difficultySnapshot, historyLimit, spacingSeconds } from './difficulty.js';
import { supplyView } from './supply.js';
import { dominanceView, winnerShare } from './dominance.js';

const PAGES = [
  ['/', 'Overview', '01'], ['/node', 'Node & peers', '02'], ['/explorer', 'Explorer', '03'],
  ['/mempool', 'Mempool', '04'], ['/wallet', 'Wallet', '05'], ['/visualizer', 'Visualizer', '06'],
  ['/multisig', 'Multisig', '07'],
];
const [theme, setTheme] = signal('dark');
const h = (tag, attrs, ...children) => createComponent(tag, { attrs, children });
const number = new Intl.NumberFormat('en-US');
const displayNumber = value => Number.isSafeInteger(value) ? number.format(value) : '—';
const displayText = value => typeof value === 'string' ? value : '—';
const asList = value => Array.isArray(value) ? value : [];
const time = value => Number.isSafeInteger(value) && value >= 0 && value < 8.64e12
  ? new Date(value * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC') : '—';
const blank = '—';
const present = (value, fallback = blank) => value === null || value === undefined ? fallback : value;

function textCell(value, monochrome = false) {
  return h('td', { class: monochrome ? 'mono' : '' }, String(present(value)));
}
function notice(message, role = 'status') {
  return h('p', { class: 'notice ' + (role === 'alert' ? 'error' : ''), role }, message);
}
function metric(label, value, detail) {
  return h('article', { class: 'metric' }, h('p', { class: 'eyebrow' }, label),
    h('p', { class: 'metric-value' }, value), h('p', { class: 'muted' }, detail));
}
function table(labels, rows, empty) {
  if (!rows.length) return notice(empty);
  return h('div', { class: 'table-scroll', tabindex: '0' }, h('table', {},
    h('thead', {}, h('tr', {}, ...labels.map(label => h('th', { scope: 'col' }, label)))),
    h('tbody', {}, ...rows.map(row => h('tr', {}, ...row)))));
}
function keyValues(entries) {
  return h('dl', { class: 'facts' }, ...entries.flatMap(([name, value]) =>
    [h('dt', {}, name), h('dd', { class: 'mono' }, value)]));
}
function section(title, ...children) {
  return h('section', { class: 'panel' }, h('h2', {}, title), ...children);
}
function toggleTheme() {
  const next = theme() === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  setTheme(next);
}

function layout(path, subtitle, contents) {
  const title = PAGES.find(([route]) => route === path)?.[1] ?? 'Overview';
  return h('div', { class: 'workspace' },
    h('aside', { class: 'sidebar' },
      h('a', { href: '/', 'x-link': '', class: 'brand', 'aria-label': 'Scruple overview' },
        h('span', { class: 'emblem', 'aria-hidden': 'true' }, '℈'),
        h('span', {}, h('strong', {}, 'Scruple'), h('small', {}, 'XSL · Post-quantum node'))),
      h('p', { class: 'eyebrow nav-label' }, 'Workspace'),
      h('nav', { 'aria-label': 'Workspace' }, ...PAGES.map(([route, label, tag]) =>
        h('a', { href: route, 'x-link': '', 'aria-current': route === path ? 'page' : 'false' },
          h('span', { class: 'nav-code', 'aria-hidden': 'true' }, tag), label))),
      h('div', { class: 'sidebar-foot' },
        h('p', { class: 'muted' }, hasNativeBridge() ? 'CrossWeb native transport' : 'Loopback browser transport'),
        h('button', { type: 'button', onclick: toggleTheme }, () => theme() === 'dark' ? 'Light appearance' : 'Dark appearance'))),
    h('main', { class: 'content', id: 'content', tabindex: '-1' },
      h('header', { class: 'page-head' }, h('div', {},
        h('p', { class: 'eyebrow' }, 'Local node workspace'), h('h1', {}, title),
        h('p', { class: 'muted' }, subtitle)), h('span', { class: 'badge' }, 'Read-only build')),
      contents));
}

function readPanel(load, view) {
  const [state, setState] = signal({ stage: 'loading' });
  let generation = 0;
  async function refresh() {
    const id = ++generation;
    setState({ stage: 'loading' });
    try {
      const data = await load();
      if (id === generation) setState({ stage: 'ready', data });
    } catch (error) {
      if (id === generation) setState({ stage: 'error', message: error.message || 'Read failed.' });
    }
  }
  return createComponent('div', {
    children: [
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: refresh }, 'Refresh live data')),
      () => {
        const value = state();
        if (value.stage === 'loading') return notice('Reading the local node…');
        if (value.stage === 'error') return notice(value.message, 'alert');
        return view(value.data);
      },
    ],
    onMount: refresh,
    onUnmount: () => { generation += 1; },
  });
}

function overview(info) {
  return h('div', { class: 'stack' },
    h('div', { class: 'metrics' },
      metric('Network', typeof info.network === 'string' && info.network ? info.network.toUpperCase() : 'Unreported', 'Network configured on the node'),
      metric('Validated height', displayNumber(info.height), 'Active chain'),
      metric('Peers', displayNumber(info.connected_peers), 'Connected right now'),
      metric('Mempool', displayNumber(info.mempool_len), 'Transactions waiting')),
    section('Chain status', keyValues([
      ['Tip hash', displayText(info.tip_hash)], ['Genesis hash', displayText(info.genesis_hash)],
      ['Header height', displayNumber(info.header_height)], ['UTXOs', displayNumber(info.utxo_count)],
      ['Next target', displayText(info.next_target_bits)], ['Pruned below', displayNumber(info.pruned_below_height)],
    ])));
}

function nodePage([info, peers]) {
  return h('div', { class: 'stack' }, overview(info), section('Connected peers',
    table(['Peer', 'Direction', 'Best height', 'Round-trip'],
      asList(peers).slice(0, 128).map(peer => [
        textCell(displayText(peer.addr), true), textCell(displayText(peer.direction)),
        textCell(displayNumber(peer.best_height)), textCell(Number.isSafeInteger(peer.rtt_ms) ? peer.rtt_ms + ' ms' : blank),
      ]), 'The node reports no connected peers.')));
}

function mempoolPage(result) {
  return h('div', { class: 'stack' },
    h('div', { class: 'metrics two' }, metric('Transactions', displayNumber(result.count), 'Current mempool'),
      metric('Bytes', displayNumber(result.bytes), 'Serialized transactions')),
    section('Pending transactions', table(['Transaction ID', 'Bytes', 'Fee (grains)', 'Grains / byte'],
      asList(result.txs).slice(0, 128).map(tx => [
        textCell(displayText(tx.txid), true), textCell(displayNumber(tx.bytes)), textCell(displayNumber(tx.fee)),
        textCell(Number.isFinite(tx.fee_per_byte) ? tx.fee_per_byte.toFixed(2) : blank),
      ]), 'The node reports an empty mempool.'),
    asList(result.txs).length > 128 ? notice('Showing the first 128 transactions.') : null));
}

const EXPLORER_ROW_LIMIT = 128;

function explorerRows(labels, values, row, empty) {
  const rows = asList(values);
  return h('div', {},
    table(labels, rows.slice(0, EXPLORER_ROW_LIMIT).map(row), empty),
    rows.length > EXPLORER_ROW_LIMIT ? notice('Showing the first 128 rows.') : null);
}

function searchResult(kind, data, lookup) {
  if (kind === 'block') return section('Block ' + displayNumber(data.height), keyValues([
    ['Hash', displayText(data.hash)], ['Previous hash', displayText(data.prev_hash)], ['Merkle root', displayText(data.merkle_root)],
    ['Time', time(data.timestamp)], ['Target', displayText(data.target_bits)], ['Transactions', displayNumber(data.tx_count)],
    ['Size (bytes)', displayNumber(data.bytes)],
  ]), explorerRows(['Transaction ID'], data.txids, id => [
    h('td', { class: 'mono' }, typeof id === 'string' && /^[a-f0-9]{64}$/i.test(id)
      ? h('button', { type: 'button', onclick: () => lookup('transaction', id) }, id)
      : blank),
  ], 'No transaction IDs returned.'));
  return section('Transaction details', keyValues([
    ['Transaction ID', displayText(data.txid)], ['Witness ID', displayText(data.wtxid)], ['Status', displayText(data.status)],
    ['Confirmations', displayNumber(data.confirmations)], ['Block height', displayNumber(data.block_height)],
    ['Transaction index', displayNumber(data.tx_index)], ['Bytes', displayNumber(data.bytes)],
    ['Fee (grains)', displayNumber(data.fee)],
  ]), h('h3', {}, 'Inputs'),
  explorerRows(['Height:tx:out', 'Previous output address', 'Amount (grains)'], data.inputs, input => [
    textCell([input.height, input.tx_index, input.out_index].map(n => Number.isSafeInteger(n) ? String(n) : blank).join(':'), true),
    textCell(displayText(input.address), true), textCell(displayNumber(input.amount)),
  ], data.is_coinbase === true ? 'Coinbase transaction: no previous outputs.' : 'No inputs returned.'),
  h('h3', {}, 'Outputs'),
  explorerRows(['Index', 'Output address', 'Amount (grains)'], data.outputs, output => [
    textCell(displayNumber(output.index)), textCell(displayText(output.address), true), textCell(displayNumber(output.amount)),
  ], 'No outputs returned.'));
}

function explorer() {
  const [search, setSearch] = signal(null);
  let generation = 0;
  async function lookup(kind, value) {
    const id = ++generation;
    setSearch({ stage: 'loading' });
    try {
      const { method, params } = requestForSearch(kind, value);
      const result = await readNode(method, params);
      if (id === generation) setSearch({ stage: 'ready', kind, result });
    } catch (error) {
      if (id === generation) setSearch({ stage: 'error', message: error.message || 'Read failed.' });
    }
  }
  const form = createComponent('form', {
    attrs: { class: 'search' },
    children: [
      h('label', {}, 'Look up', h('select', { name: 'kind' }, h('option', { value: 'block' }, 'Block'),
        h('option', { value: 'transaction' }, 'Transaction'))),
      h('label', {}, 'Height or hash', h('input', { name: 'value', type: 'text', required: true, maxlength: '64', autocomplete: 'off', spellcheck: 'false' })),
      h('button', { type: 'submit' }, 'Look up'),
    ],
    onSubmit(_event, element) {
      const data = new FormData(element);
      return lookup(data.get('kind'), data.get('value'));
    },
    onUnmount: () => { generation += 1; },
  });
  return h('div', { class: 'stack' },
    section('Find a block or transaction', form,
      () => {
        const value = search();
        if (!value) return notice('Enter a block height or 64-digit hex hash.');
        if (value.stage === 'loading') return notice('Looking up local chain data…');
        if (value.stage === 'error') return notice(value.message, 'alert');
        return searchResult(value.kind, value.result, lookup);
      }),
    readPanel(() => readNode('get_headers', { count: 16 }), data => section('Recent headers',
      table(['Height', 'Hash', 'Time', 'Target'], asList(data.headers).slice().reverse().map(header => [
        textCell(displayNumber(header.height)), textCell(displayText(header.hash), true),
        textCell(time(header.timestamp)), textCell(displayText(header.target_bits), true),
      ]), 'The node returned no headers.'))));
}

async function readDifficulty() {
  for (let attempt = 0; attempt < 2; ++attempt) {
    const [info, headers] = await Promise.all([readNode('info'), readNode('get_headers', { count: historyLimit })]);
    const result = difficultySnapshot(info, headers);
    if (result) return result;
  }
  throw new Error('No consistent active-tip snapshot. Refresh to try again.');
}

const decimals = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });

function difficultyChart(data) {
  const figure = h('figure', { class: 'difficulty-chart' });
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 600 175');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'History and next projected mining difficulty');
  const work = [...data.points.map(point => point.hashes), data.next];
  const low = Math.min(...work) * 0.9;
  const high = Math.max(low + 1, Math.max(...work) * 1.08);
  const x = index => 18 + 564 * index / (work.length - 1);
  const y = value => 157 - 139 * (value - low) / (high - low);
  function line(points, projected) {
    const path = document.createElementNS(svg.namespaceURI, 'polyline');
    path.setAttribute('class', projected ? 'difficulty-projected' : 'difficulty-history');
    path.setAttribute('points', points.map(([x, y]) => x + ',' + y).join(' '));
    svg.appendChild(path);
  }
  if (data.points.length > 1) line(data.points.map((point, index) => [x(index), y(point.hashes)]), false);
  line([[x(work.length - 2), y(work.at(-2))], [x(work.length - 1), y(data.next)]], true);
  figure.append(svg, h('figcaption', { class: 'muted' },
    'Validated blocks ' + data.points[0].height + '–' + data.points.at(-1).height +
    ' · dashed: next block #' + data.height));
  return figure;
}

function cadenceChart(data) {
  const bars = data.points.filter(point => point.seconds !== null);
  if (!bars.length) return notice('Need at least two blocks for cadence.');
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 600 160');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Recent block intervals with a 300-second target');
  const cap = Math.min(spacingSeconds * 6, Math.max(spacingSeconds * 2, ...bars.map(p => p.seconds)));
  const baseline = 144;
  const slot = 576 / bars.length;
  const draw = (name, fields) => {
    const el = document.createElementNS(svg.namespaceURI, name);
    for (const [key, value] of Object.entries(fields)) el.setAttribute(key, value);
    svg.appendChild(el);
    return el;
  };
  bars.forEach((point, i) => {
    const height = Math.max(2, Math.min(cap, point.seconds) * 128 / cap);
    const speed = point.seconds <= spacingSeconds ? 'fast' : point.seconds <= spacingSeconds * 2 ? 'slow' : 'late';
    const bar = draw('rect', { x: 13 + i * slot, y: baseline - height,
      width: Math.max(2, slot - 2), height, class: 'cadence-' + speed });
    const label = document.createElementNS(svg.namespaceURI, 'title');
    label.textContent = 'Block #' + point.height + ': ' + point.seconds + ' seconds';
    bar.appendChild(label);
  });
  const target = baseline - spacingSeconds * 128 / cap;
  draw('line', { x1: 12, x2: 588, y1: target, y2: target, class: 'cadence-target' });
  const mean = bars.reduce((sum, point) => sum + point.seconds, 0) / bars.length;
  return h('figure', { class: 'difficulty-chart' }, svg,
    h('figcaption', { class: 'muted' }, bars.length + ' intervals · average ' + decimals.format(mean) +
      ' seconds · dashed: 300-second target · bars capped at ' + cap + ' seconds'));
}

const grainsPerXsl = 100_000_000n;
const holderLabels = {
  'single-block': 'Solo Block', 'static-miner': 'Static Miner',
  'miner-and-wallet': 'Miner + Tx', active: 'Active',
};

function displayXsl(grains) {
  const fraction = (grains % grainsPerXsl).toString().padStart(8, '0').replace(/0+$/, '');
  return number.format(grains / grainsPerXsl) + (fraction ? '.' + fraction : '') + ' XSL';
}

function percentTenths(grains, total) {
  return total ? (grains * 1000n + total / 2n) / total : 0n;
}

function displayShare(grains, total) {
  const p = percentTenths(grains, total);
  return p / 10n + '.' + p % 10n + '%';
}

function supplyChart(view) {
  if (!view.total) return notice('No UTXOs indexed yet.');
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 10000 300');
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Circulating supply concentration');
  let cumulative = 0n, offset = 0n;
  const labels = view.segments.map(segment => {
    const style = 'supply-' + (segment.type === 'leader' ? segment.rank : segment.type);
    const label = segment.type === 'leader' ? '#' + segment.rank + ' (' + segment.address.slice(0, 8) + '…)'
      : segment.type === 'solo' ? '1-block solo (' + number.format(segment.count) + ')' : 'Other addresses';
    cumulative += segment.grains;
    const end = cumulative * 10000n / view.total;
    const share = displayShare(segment.grains, view.total);
    const bar = document.createElementNS(svg.namespaceURI, 'rect');
    for (const [key, value] of Object.entries({ x: offset, y: 0, width: end - offset, height: 300, class: style })) {
      bar.setAttribute(key, String(value));
    }
    const title = document.createElementNS(svg.namespaceURI, 'title');
    title.textContent = label + ': ' + share;
    bar.appendChild(title);
    svg.appendChild(bar);
    offset = end;
    return h('li', {}, h('span', { class: 'supply-key ' + style, 'aria-hidden': 'true' }), label + ': ' + share);
  });
  return h('figure', { class: 'supply-chart' }, svg, h('figcaption', {}, h('ul', {}, ...labels)));
}

function supplyResults(view, height) {
  return h('div', { class: 'stack' },
    h('div', { class: 'metrics' },
      metric('Circulating supply', displayXsl(view.total), 'Validated height ' + displayNumber(height)),
      metric('Funded addresses', number.format(view.funded), 'Addresses with UTXOs'),
      metric('Solo-block addresses', number.format(view.single), 'Exactly one coinbase UTXO')),
    section('Supply concentration', supplyChart(view)),
    section('On-chain address rich list (top 15)', table(
      ['Rank', 'Address', 'Balance', 'Share', 'UTXOs', 'Pattern'],
      view.rich.slice(0, 15).map((row, i) => [
        textCell(i + 1), textCell(row.address, true), textCell(displayXsl(row.grains)),
        textCell(displayShare(row.grains, view.total)), textCell(number.format(row.utxos)),
        textCell(holderLabels[row.pattern]),
      ]), 'No UTXOs indexed yet.')));
}

function dominanceResults(view, height) {
  return h('div', { class: 'stack' },
    h('p', { class: 'muted' }, 'Last ' + view.window + ' blocks · ' +
      view.unique + ' unique addresses · validated height ' + displayNumber(height)),
    table(['Rank', 'Miner address', 'Blocks won', 'Share'], view.shown.map((row, i) => [
      textCell(i + 1), textCell(row.address, true), textCell(row.blocks_won),
      h('td', {}, h('progress', { value: row.blocks_won, max: view.window,
        'aria-label': 'Share of recent blocks for ' + row.address }), ' ' +
        winnerShare(row.blocks_won, view.window)),
    ]), 'No recent non-genesis block bodies are available.'));
}

function analyticsPanel({ method, derive, render, title, label, panelClass = '', messages }) {
  const [visible, setVisible] = signal(false);
  const [status, setStatus] = signal({ message: '' });
  let generation = 0, timer, shownTip = '';
  function clear() {
    ++generation;
    shownTip = '';
    clearTimeout(timer);
  }
  async function read(id) {
    try {
      const result = await readNode(method);
      if (id !== generation) return;
      if (result?.state === 'ready') {
        const info = await readNode('info');
        if (id !== generation) return;
        const view = derive(info, result);
        if (view) {
          // Preserve focus and text selection when polling an unchanged tip.
          if (shownTip !== info.tip_hash) setStatus({ view, height: info.height });
          shownTip = info.tip_hash;
        } else {
          shownTip = '';
          setStatus({ message: 'The snapshot no longer matches the active tip. Checking again…' });
        }
      } else {
        if (!Object.hasOwn(messages, result?.state)) throw new Error('Invalid chain analytics response.');
        shownTip = '';
        setStatus({ message: messages[result.state] });
      }
      timer = setTimeout(() => read(id), 3000);
    } catch (error) {
      if (id === generation) {
        shownTip = '';
        setStatus({ error: true, message: label + ' unavailable: ' + error.message });
      }
    }
  }
  const lower = label.toLowerCase();
  function toggle() {
    clear();
    const open = !visible();
    setVisible(open);
    if (open) {
      setStatus({ message: 'Requesting ' + lower + '…' });
      read(generation);
    }
  }
  return createComponent('section', {
    attrs: { class: 'panel analytics-panel ' + panelClass },
    children: [
      h('h2', {}, title),
      h('button', { type: 'button', onclick: toggle }, () => (visible() ? 'Hide ' : 'Show ') + lower),
      () => {
        if (!visible()) return null;
        const state = status();
        return state.view ? render(state.view, state.height) : notice(state.message, state.error ? 'alert' : 'status');
      },
    ],
    onUnmount: clear,
  });
}

function supplyPanel() {
  return analyticsPanel({
    method: 'utxo_analytics', derive: supplyView, render: supplyResults,
    title: 'Supply and address distribution', label: 'Supply analytics', panelClass: 'supply-panel',
    messages: {
      deferred: 'Syncing blocks. Supply and the rich list will appear after initial block download.',
      pending: 'Waiting for an active-tip analytics snapshot…',
      unavailable: 'The local node could not complete the supply scan. Checking again…',
    },
  });
}

function dominancePanel() {
  return analyticsPanel({
    method: 'miner_dominance', derive: dominanceView, render: dominanceResults,
    title: 'Recent block winners', label: 'Miner rankings', panelClass: 'dominance-panel',
    messages: {
      pending: 'Waiting for an active-tip miner ranking…',
      unavailable: 'The local node could not read recent block winners. Checking again…',
    },
  });
}

function visualizer(data) {
  return h('div', { class: 'stack' }, section('Network difficulty & implied hashrate',
    keyValues([
      ['Next block', '#' + displayNumber(data.height) + ' · ' + data.bits],
      ['Expected hashes', number.format(data.next)],
      ['Implied hashrate', decimals.format(data.hashRate) + ' H/s'],
      ['Change from tip', (data.stepDelta > 0 ? '+' : '') + decimals.format(data.stepDelta) + '%'],
      ['Relative to genesis', decimals.format(data.genesisMultiple) + '×'],
    ]),
    difficultyChart(data),
    keyValues([
      ['RandomX epoch', '#' + displayNumber(data.epoch.index) + ' · ' +
        displayNumber(data.epoch.into) + ' / ' + displayNumber(data.epoch.span) + ' blocks'],
      ['Seed rotation', 'In ' + displayNumber(data.epoch.remaining) + ' blocks'],
    ]),
    h('p', { class: 'muted' }, 'The projection comes from the node. Implied hashrate uses the protocol’s 300-second target and is not measured miner activity.'),
    table(['Height', 'Compact target', 'Expected hashes', 'Implied H/s', 'Interval'],
      data.points.map(point => [
        textCell(displayNumber(point.height)), textCell(point.bits, true),
        textCell(number.format(point.hashes)), textCell(decimals.format(point.hashes / spacingSeconds)),
        textCell(point.seconds === null ? '—' : number.format(point.seconds) + ' s'),
      ]), 'No validated history.')),
    section('Block interval cadence', cadenceChart(data)));
}

function manualVault() {
  if (!hasNativeBridge()) return section('Manual vault derivation',
    notice('Open the native Scruple desktop to derive a vault locally.'));
  const [state, setState] = signal(null);
  let generation = 0;
  const network = h('select', { id: 'vault-network', required: true },
    h('option', { value: '' }, 'Choose a network'),
    h('option', { value: 'mainnet' }, 'Mainnet'),
    h('option', { value: 'testnet' }, 'Testnet'),
    h('option', { value: 'devnet' }, 'Devnet'));
  const threshold = h('input', { id: 'vault-threshold', type: 'number', min: '1', max: '15',
    step: '1', value: '2', required: true });
  const keys = h('textarea', { id: 'vault-keys', class: 'mono', rows: '6', maxlength: '8192',
    spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off',
    placeholder: 'One 166-character hex public key per line' });
  const invalidate = () => { generation++; setState(null); };
  const form = createComponent('form', {
    attrs: { class: 'vault-form', oninput: invalidate, onsubmit: async event => {
      event.preventDefault();
      if (state()?.pending) return;
      const generationAtSubmit = ++generation;
      const form = event.currentTarget;
      const selected = form.querySelector('#vault-network').value;
      setState({ pending: true });
      try {
        const result = await deriveVault(selected, form.querySelector('#vault-threshold').valueAsNumber,
          form.querySelector('#vault-keys').value);
        if (generation === generationAtSubmit) setState({ result, network: selected });
      } catch (error) {
        if (generation === generationAtSubmit) setState({ error: error.message });
      }
    } },
    children: [
      h('label', { for: 'vault-network' }, 'Vault network'), network,
      h('label', { for: 'vault-threshold' }, 'Threshold (M)'), threshold,
      h('label', { for: 'vault-keys' }, 'Cosigner public keys'), keys,
      h('p', { class: 'muted' }, 'Blank lines and lines starting with # are ignored. Never enter recovery words or private keys.'),
      h('button', { type: 'submit' }, 'Derive vault address'),
      () => {
        const value = state();
        if (!value) return null;
        if (value.pending) return notice('Checking public keys…');
        if (value.error) return notice(value.error, 'alert');
        return h('div', { role: 'status', class: 'vault-result' },
          keyValues([['Network', value.network], ['Vault address', value.result.address],
            ['Vault security code', value.result.code]]));
      },
    ],
    onUnmount: () => { generation++; },
  });
  return section('Manual hex key vault derivation',
    h('p', { class: 'muted' }, 'Checks the supplied public keys and derives an address offline. Does not save or open a vault, prove key ownership, or move funds.'), form);
}

function wallet() {
  return h('div', { class: 'stack' }, section('Wallet not available in this build',
    notice('This workspace has no active wallet. It does not load secrets, send funds, or fabricate balances.'),
    h('p', { class: 'muted' }, 'Wallet storage, receive and send flows, coin control, mining controls, and multisig remain listed in the parity manifest.')));
}

const overviewPage = () => layout('/', 'Inspect the active chain and your local node.', readPanel(() => readNode('info'), overview));
defineRoute({ path: '/', component: overviewPage });
defineRoute({ path: '/overview', component: overviewPage });
defineRoute({ path: '/node', component: () => layout('/node', 'Inspect sync state and connected peers.',
  readPanel(() => Promise.all([readNode('info'), readNode('peers')]), nodePage)) });
defineRoute({ path: '/explorer', component: () => layout('/explorer', 'Browse validated headers and look up local chain data.', explorer()) });
defineRoute({ path: '/mempool', component: () => layout('/mempool', 'Inspect pending transactions without broadcasting or modifying them.',
  readPanel(() => readNode('mempool'), mempoolPage)) });
defineRoute({ path: '/multisig', component: () => layout('/multisig', 'Derive a vault address from public keys.', manualVault()) });
defineRoute({ path: '/wallet', component: () => layout('/wallet', 'Wallet operations require a native wallet backend.', wallet()) });
defineRoute({ path: '/visualizer', component: () => layout('/visualizer', 'Read the node’s difficulty projection and recent active-chain history.',
  h('div', { class: 'stack' }, readPanel(readDifficulty, visualizer), supplyPanel(), dominancePanel())) });
startApp('#app');
