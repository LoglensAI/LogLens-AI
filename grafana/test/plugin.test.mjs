import './ts.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const { levelOf, searched, marked, fieldsOf, withWord } = await import('../src/lines.ts');
const { asToml, START, UNIT } = await import('../src/rule.ts');
const { asTicket } = await import('../src/ticket.ts');
const { short, duration, spoken, valued, fileName } = await import('../src/format.ts');
const { COMING, coming } = await import('../src/premium.ts');

test('the level of a line', () => {
  assert.equal(levelOf('2026-01-01 10:00:00 ERROR db: gone'), 'error');
  assert.equal(levelOf('{"level":"warn","msg":"slow"}'), 'warning');
  assert.equal(levelOf('[FATAL] out of memory'), 'critical');
  assert.equal(levelOf('INFO the error page was sent'), 'info');
  assert.equal(levelOf('hello'), '');
});

test('the words of a search are marked, levels and excluded words are not', () => {
  assert.deepEqual(searched('timeout "db 1" -retry level:error /user \\d+/ -"no more"'), ['timeout', 'db 1']);
  assert.deepEqual(marked('a Timeout here', ['timeout']), [{ text: 'a ', hit: false }, { text: 'Timeout', hit: true }, { text: ' here', hit: false }]);
  assert.deepEqual(marked('cost (1+1)', ['(1+1)'])[1], { text: '(1+1)', hit: true });
});

test('fields of JSON lines and of key=value lines', () => {
  assert.deepEqual(fieldsOf('{"a":1,"b":{"c":"x"},"d":null}'), [['a', '1'], ['b.c', 'x'], ['d', 'null']]);
  assert.deepEqual(fieldsOf('INFO order=7 user="a b" done'), [['order', '7'], ['user', 'a b']]);
  assert.deepEqual(fieldsOf('{broken}'), []);
});

test('a word is added to a search so that the server reads it back as one word', () => {
  assert.equal(withWord('x', 'abc'), 'x abc');
  assert.equal(withWord('', 'say "hi" now', true), '-"say \\"hi\\" now"');
  assert.deepEqual(searched(withWord('', 'say "hi" now')), ['say "hi" now']);
  assert.deepEqual(searched(withWord('', '-9')), ['-9']);
});

test('a rule as TOML', () => {
  const draft = { measure: 'p99', above: true, value: '800', app: 'a "b"', wait: '5m', severity: 'error' };
  const text = asToml(draft, { name: 'p99', about: '', unit: 'seconds', window: '5m' });
  assert.match(text, /when = "p99 > 800ms"\n/);
  assert.match(text, /app = "a \\"b\\""\n/);
  assert.ok(!asToml({ ...draft, wait: '0s', app: '' }).includes('for ='));
  assert.ok(Object.keys(START).length > 8 && UNIT.percent === '%');
});

test('numbers and times as people read them', () => {
  assert.equal(short(12345), '12.3k');
  assert.equal(short(null), '–');
  assert.equal(duration(0.0421), '42 ms');
  assert.equal(spoken(7200), '2 hours');
  assert.equal(valued(12.4, 'percent'), '12%');
  assert.equal(valued(1.96, 'seconds'), '1.96 s');
  assert.equal(fileName('C:\\a\\b.py'), 'b.py');
});

test('a problem as a ticket', () => {
  const text = asTicket({
    app: 'shop', title: 'no price', first: 0, last: 60, lines: 3, why: ['new'], sample: 'a ``` b',
    failure: { title: 'Not found', what: 'W', look: 'L' },
    stack: { file: 'pricing.py', line: 31, function: 'price', error: 'KeyError', message: "'x'" },
  });
  assert.match(text, /^## Not found \(shop\)/);
  assert.match(text, /`pricing\.py:31` in `price`/);
  assert.equal(text.split('```').length, 3);
});

test('every locked feature says what there is today, and all pages of plugin.json exist', () => {
  for (const c of COMING) {
    assert.ok(c.today && c.brings.length === 3, c.id);
  }
  const read = (p) => readFileSync(new URL(`../src/${p}`, import.meta.url), 'utf8');
  const all = ['pages/Now.tsx', 'pages/Problems.tsx', 'pages/Logs.tsx', 'pages/Alerts.tsx', 'components/ProblemView.tsx'].map(read).join('\n');
  for (const m of all.matchAll(/<Locked id="(\w+)"/g)) {
    assert.ok(coming(m[1]), m[1]);
  }
  const app = read('App.tsx');
  for (const page of JSON.parse(read('plugin.json')).includes.filter((i) => i.path?.startsWith('/a/'))) {
    assert.ok(app.includes(page.path.split('/').pop()), page.path);
  }
});
