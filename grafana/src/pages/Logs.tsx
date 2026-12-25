import { css, cx } from '@emotion/css';
import { dateTimeFormat, GrafanaTheme2 } from '@grafana/data';
import { Button, Icon, Input, Select, useStyles2, useTheme2 } from '@grafana/ui';
import React, { useEffect, useMemo, useState } from 'react';
import { ago, clock, plural, short, spoken } from '../format';
import { fieldsOf, levelOf, marked, searched, withWord } from '../lines';
import type { LogLine, Pattern, Severity } from '../types';
import { go, PageProps } from '../components/Shell';
import { Choice, colorOf, copy, Loading, Locked, Mark, Nothing, Trouble, useLoad } from '../components/ui';

const LEVELS = [
  { value: '', label: 'All levels' },
  { value: 'level:error,fatal', label: 'Errors' },
  { value: 'level:warn,error,fatal', label: 'Warnings and up' },
];
const BARS = 80;
const PAGE = 300;
/** The time at the start of a line, which already stands in its own column. */
const STAMP = /^\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?\]?\s*/;

export function Logs({ api, span, query }: PageProps) {
  const s = useStyles2(styles);
  const q = query.q ?? '';
  const level = query.level ?? '';
  const app = query.app ?? '';
  const view = query.view === 'patterns' ? 'patterns' : 'lines';
  const [typed, setTyped] = useState(q);
  const [live, setLive] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  useEffect(() => setTyped(q), [q]);
  const at = Number(query.at) || 0;
  const wide = at ? Math.min(span, 1200) : span;
  const full = `${q} ${level}`.trim();
  const window = () => {
    const until = at ? at + wide / 2 : Date.now() / 1000;
    return { since: until - wide, until };
  };
  const key = [api.source.uid, q, level, app, wide, at];
  const apps = useLoad(() => api.apps(), [api.source.uid]);
  const found = useLoad(
    async () => {
      const { since, until } = window();
      const step = Math.max(1, Math.ceil(wide / BARS));
      const [all, bad, body] = await Promise.all([
        api.count(full, app, since, until, step),
        level.startsWith('level:error') ? undefined : api.count(`${q} level:error,fatal`.trim(), app, since, until, step),
        view === 'patterns' ? api.patterns(full, app, since, until) : api.lines(full, app, since, until, limit),
      ]);
      return { since, until, step, all, bad: bad ?? all, body };
    },
    [...key, view, limit],
    live ? 3000 : at ? 0 : 60_000
  );
  const v = found.value;
  const submit = () => go({ q: typed.trim() || undefined });
  return (
    <>
      <form
        className={s.search}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Input
          prefix={<Icon name="search" />}
          aria-label="Search the logs"
          placeholder={'timeout "db 1" -retry /user \\d+/'}
          value={typed}
          onChange={(e) => setTyped(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              submit();
            }
          }}
          onBlur={() => typed.trim() !== q && submit()}
        />
        <Select
          width={24}
          aria-label="Service"
          placeholder="All services"
          isClearable
          options={(apps.value ?? []).map((a) => ({ value: a, label: a }))}
          value={app || null}
          onChange={(x) => go({ app: x?.value })}
        />
        <Choice label="Level" value={level} options={LEVELS} onChange={(x) => go({ level: x || undefined })} />
        <Button type="button" variant={live ? 'primary' : 'secondary'} icon={live ? 'pause' : 'play'} disabled={!!at} onClick={() => setLive(!live)}>
          {live ? 'Live' : 'Go live'}
        </Button>
        <Locked id="ask">Ask in plain words</Locked>
      </form>
      {at > 0 && (
        <p className={s.dim}>
          The {spoken(wide)} around {clock(at)}.{' '}
          <button type="button" className={s.link} onClick={() => go({ at: undefined })}>
            Back to now
          </button>
        </p>
      )}
      <Trouble error={found.error} onRetry={found.again} />
      {!v && !found.error && <Loading rows={10} />}
      {v && (
        <>
          <Histogram {...v} at={at} onPick={(t) => go({ at: String(Math.round(t)), span: String(Math.max(900, Math.min(span, v.step * 6))) })} />
          <div className={s.bar}>
            <Choice
              label="Show"
              value={view}
              options={[
                { value: 'lines', label: 'Lines' },
                { value: 'patterns', label: 'Patterns', title: 'The same message once, with how often and when' },
              ]}
              onChange={(x) => go({ view: x === 'patterns' ? x : undefined })}
            />
            <span className={s.dim}>
              {'patterns' in v.body
                ? `${plural(v.body.total, 'line')} are ${plural(v.body.kinds, 'message')}${v.body.about ? `. Counted from ${short(v.body.lines, 0)} lines spread over the time` : ''}`
                : `${plural(v.all.count, 'line')}${v.all.count > v.body.lines.length ? `, the newest ${v.body.lines.length} are shown` : ''}`}
            </span>
          </div>
          {v.all.count === 0 ? (
            <Nothing title="No line fits">
              {q || level || app ? 'Take a word or a filter away, or choose a longer time.' : 'No log lines came in during this time.'}
            </Nothing>
          ) : 'patterns' in v.body ? (
            <Patterns rows={v.body.patterns} since={v.since} until={v.until} onSearch={(x) => go({ q: x, view: undefined })} />
          ) : (
            <Lines rows={v.body.lines} words={searched(q)} showApp={!app} q={q} />
          )}
          {'lines' in v.body && !('patterns' in v.body) && v.all.count > v.body.lines.length && limit < 5000 && (
            <Button variant="secondary" fill="outline" className={s.more} onClick={() => setLimit(limit * 3)}>
              Show older lines
            </Button>
          )}
        </>
      )}
    </>
  );
}

function Histogram({ all, bad, since, until, step, onPick }: {
  all: { steps: Array<[number, number]> }; bad: { steps: Array<[number, number]> }; since: number; until: number; step: number; at: number;
  onPick: (t: number) => void;
}) {
  const s = useStyles2(styles);
  const theme = useTheme2();
  const [over, setOver] = useState<number | null>(null);
  const start = Math.floor(since / step) * step;
  const n = Math.ceil((until - start) / step);
  const { a, b, top } = useMemo(() => {
    const fill = (steps: Array<[number, number]>) => {
      const out = new Array<number>(n).fill(0);
      steps.forEach(([t, v]) => {
        const i = Math.floor((t - start) / step);
        if (i >= 0 && i < n) {
          out[i] += v;
        }
      });
      return out;
    };
    const every = fill(all.steps);
    return { a: every, b: fill(bad.steps), top: Math.max(...every, 1) };
  }, [all, bad, n, start, step]);
  const H = 64;
  const label =
    over === null
      ? `up to ${short(top)} lines in ${spoken(step)}`
      : `${clock(start + over * step)}: ${plural(a[over], 'line')}${b[over] ? `, ${plural(b[over], 'error')}` : ''}`;
  return (
    <div className={s.histogram} onMouseLeave={() => setOver(null)}>
      <div className={s.dim}>{label}</div>
      <svg viewBox={`0 0 ${n} ${H}`} preserveAspectRatio="none" role="img" aria-label="Log lines over time, errors in red">
        {a.map((v, i) => {
          const h = v ? Math.max(1.5, (v / top) * H) : 0;
          const r = b[i] ? Math.max(1.5, (Math.min(b[i], v) / top) * H) : 0;
          return (
            <g key={i} onMouseEnter={() => setOver(i)} onClick={() => onPick(start + (i + 0.5) * step)}>
              <rect x={i} y={0} width={1} height={H} fill={over === i ? theme.colors.action.hover : 'transparent'} />
              <rect x={i + 0.1} y={H - h} width={0.8} height={Math.max(0, h - r)} fill={theme.colors.text.disabled} opacity={0.6} />
              <rect x={i + 0.1} y={H - r} width={0.8} height={r} fill={theme.colors.error.main} />
            </g>
          );
        })}
      </svg>
      <div className={cx(s.dim, s.ends)}>
        <span>{clock(since)}</span>
        <span>{clock(until)}</span>
      </div>
    </div>
  );
}

function Lines({ rows, words, showApp, q }: { rows: LogLine[]; words: string[]; showApp: boolean; q: string }) {
  const s = useStyles2(styles);
  const theme = useTheme2();
  const [open, setOpen] = useState<string>('');
  const newest = useMemo(() => [...rows].reverse(), [rows]);
  const seen = new Map<string, number>();
  return (
    <div className={s.lines} role="table" aria-label="Log lines, the newest first">
      {newest.map((row) => {
        const [time, app, text] = row;
        const base = `${time}${app}${text.length}${text.slice(-40)}`;
        const nth = (seen.get(base) ?? 0) + 1;
        seen.set(base, nth);
        const id = `${base}#${nth}`;
        const level = levelOf(text);
        const bad = level && level !== 'info';
        return (
          <div key={id} role="row" className={cx(s.line, open === id && s.opened)}>
            <button type="button" onClick={() => !window.getSelection()?.toString() && setOpen(open === id ? '' : id)} aria-expanded={open === id}>
              <i style={{ background: bad ? colorOf(theme, level as Severity) : 'transparent' }} />
              <time title={dateTimeFormat(time * 1000)}>{clock(time, true)}</time>
              {showApp && <b title={app}>{app}</b>}
              <span>
                {marked(open === id ? text : text.split('\n', 1)[0].replace(STAMP, ''), words).map((p, i) => (p.hit ? <mark key={i}>{p.text}</mark> : p.text))}
              </span>
            </button>
            {open === id && <Details row={row} q={q} />}
          </div>
        );
      })}
    </div>
  );
}

function Details({ row: [time, app, text], q }: { row: LogLine; q: string }) {
  const s = useStyles2(styles);
  const fields = fieldsOf(text);
  return (
    <div className={s.details}>
      <div className={s.detailBar}>
        <Button size="sm" variant="secondary" fill="outline" icon="copy" onClick={() => copy(text)}>
          Copy the line
        </Button>
        <Button size="sm" variant="secondary" fill="outline" icon="arrows-v" onClick={() => go({ app, at: String(time), q: undefined, level: undefined, view: undefined })}>
          What happened around it
        </Button>
        <Button size="sm" variant="secondary" fill="outline" icon="bug" onClick={() => go({ app, view: 'patterns' })}>
          Patterns of {app}
        </Button>
      </div>
      {fields.length > 0 && (
        <table>
          <tbody>
            {fields.map(([k, v], i) => (
              <tr key={`${k}${i}`}>
                <th>{k}</th>
                <td>{v}</td>
                <td>
                  <button type="button" title={`Only lines with ${v}`} aria-label={`Only lines with ${v}`} onClick={() => go({ q: withWord(q, v.slice(0, 200)) })}>
                    <Icon name="search-plus" />
                  </button>
                  <button type="button" title={`No lines with ${v}`} aria-label={`No lines with ${v}`} onClick={() => go({ q: withWord(q, v.slice(0, 200), true) })}>
                    <Icon name="search-minus" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

const FILLED = /<[A-Z*][A-Z_*]*>|<\*>/g;

/** The longest fixed part of a pattern: what to search for to see its lines. */
export const fixedPart = (pattern: string) =>
  pattern
    .split(FILLED)
    .map((x) => x.trim())
    .sort((a, b) => b.length - a.length)[0] ?? '';

function Patterns({ rows, since, until, onSearch }: { rows: Pattern[]; since: number; until: number; onSearch: (q: string) => void }) {
  const s = useStyles2(styles);
  const theme = useTheme2();
  const [only, setOnly] = useState(false);
  const [order, setOrder] = useState<'often' | 'rare' | 'new'>('often');
  const shown = useMemo(() => {
    const out = only ? rows.filter((r) => r.problem) : [...rows];
    return out.sort((a, b) => (order === 'often' ? b.count - a.count : order === 'rare' ? a.count - b.count : b.first - a.first));
  }, [rows, only, order]);
  const problems = rows.filter((r) => r.problem).length;
  return (
    <>
      <div className={s.bar}>
        <Choice
          label="Which"
          value={only ? 'bad' : 'all'}
          options={[
            { value: 'all', label: 'All messages' },
            { value: 'bad', label: `Read like a problem (${problems})` },
          ]}
          onChange={(v) => setOnly(v === 'bad')}
        />
        <Choice
          label="Order"
          value={order}
          options={[
            { value: 'often', label: 'Most often' },
            { value: 'rare', label: 'Rarest' },
            { value: 'new', label: 'Newest' },
          ]}
          onChange={setOrder}
        />
      </div>
      <div className={s.patterns}>
        {shown.map((r) => {
          const top = Math.max(...r.trend, 1);
          const color = r.problem ? colorOf(theme, r.severity === 'notice' ? 'warning' : r.severity) : theme.colors.text.disabled;
          const isNew = r.first - since > (until - since) * 0.1 && ago(r.last) === 'just now';
          return (
            <button key={r.level + r.pattern} type="button" className={s.pattern} title="Show these lines" onClick={() => onSearch(withWord('', fixedPart(r.example.length < 60 && !r.pattern.includes('<') ? r.example : r.pattern)))}>
              <span className={s.count}>{short(r.count)}</span>
              <svg width={100} height={26} viewBox={`0 0 ${r.trend.length} 26`} preserveAspectRatio="none" aria-hidden="true">
                {r.trend.map((v, i) => (v ? <rect key={i} x={i + 0.1} width={0.8} y={26 - Math.max(2, (v / top) * 26)} height={Math.max(2, (v / top) * 26)} fill={color} /> : null))}
              </svg>
              <span className={s.text}>
                <span>
                  {r.problem && <Mark of={r.severity === 'notice' ? 'warning' : r.severity} size={10} />} {r.example}
                </span>
                <small>
                  {r.apps.slice(0, 3).join(', ')}
                  {r.apps.length > 3 && ` and ${r.apps.length - 3} more`}
                  {isNew ? `, new since ${clock(r.first)}` : `, last seen ${ago(r.last)}`}
                </small>
              </span>
            </button>
          );
        })}
      </div>
    </>
  );
}

const styles = (t: GrafanaTheme2) => ({
  dim: css({ color: t.colors.text.secondary, fontSize: t.typography.bodySmall.fontSize }),
  link: css({ all: 'unset', cursor: 'pointer', textDecoration: 'underline', color: t.colors.text.link }),
  search: css({ display: 'flex', flexWrap: 'wrap', gap: t.spacing(1), alignItems: 'center', marginBottom: t.spacing(2), '& > div:first-of-type': { flex: '1 1 320px', width: 'auto' } }),
  histogram: css({ margin: t.spacing(0, 0, 2), svg: { display: 'block', width: '100%', height: 64, cursor: 'zoom-in', marginTop: 4 } }),
  ends: css({ display: 'flex', justifyContent: 'space-between', borderTop: `1px solid ${t.colors.border.medium}`, paddingTop: 3 }),
  bar: css({ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: t.spacing(1.5), margin: t.spacing(1, 0) }),
  lines: css({ borderTop: `1px solid ${t.colors.border.weak}`, fontFamily: t.typography.fontFamilyMonospace, fontSize: 12, lineHeight: 1.55 }),
  line: css({
    borderBottom: `1px solid ${t.colors.border.weak}`,
    '& > button': {
      all: 'unset',
      boxSizing: 'border-box',
      display: 'flex',
      gap: t.spacing(1.25),
      width: '100%',
      padding: '3px 6px 3px 0',
      cursor: 'pointer',
      userSelect: 'text',
      '&:hover': { background: t.colors.action.hover },
      '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: -2 },
      i: { flex: 'none', width: 3, borderRadius: 2, alignSelf: 'stretch' },
      time: { flex: 'none', color: t.colors.text.secondary },
      b: { flex: 'none', width: 120, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: t.colors.text.link },
      span: { minWidth: 0, flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      mark: { background: t.colors.warning.transparent, color: t.colors.warning.text, padding: 0, borderRadius: 2 },
    },
  }),
  opened: css({ background: t.colors.background.secondary, '&& > button span': { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }),
  details: css({
    padding: t.spacing(1, 2, 2),
    fontFamily: t.typography.fontFamily,
    table: { marginTop: t.spacing(1), fontFamily: t.typography.fontFamilyMonospace },
    th: { fontWeight: 400, color: t.colors.text.secondary, padding: '2px 16px 2px 0', verticalAlign: 'top', whiteSpace: 'nowrap' },
    td: { overflowWrap: 'anywhere', padding: '2px 8px 2px 0' },
    'td button': { all: 'unset', cursor: 'pointer', padding: '0 4px', color: t.colors.text.secondary, '&:hover, &:focus-visible': { color: t.colors.text.primary } },
  }),
  detailBar: css({ display: 'flex', flexWrap: 'wrap', gap: t.spacing(1) }),
  more: css({ marginTop: t.spacing(2) }),
  patterns: css({ borderTop: `1px solid ${t.colors.border.weak}` }),
  pattern: css({
    all: 'unset',
    boxSizing: 'border-box',
    cursor: 'pointer',
    width: '100%',
    display: 'grid',
    gridTemplateColumns: '64px 100px minmax(0, 1fr)',
    gap: t.spacing(2),
    alignItems: 'center',
    padding: t.spacing(1, 0.5),
    borderBottom: `1px solid ${t.colors.border.weak}`,
    '&:hover': { background: t.colors.action.hover },
    '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: -2 },
    svg: { flex: 'none' },
  }),
  count: css({ textAlign: 'right', fontSize: t.typography.h5.fontSize, fontWeight: 500 }),
  text: css({
    minWidth: 0,
    '& > span': { display: 'block', fontFamily: t.typography.fontFamilyMonospace, fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
    small: { color: t.colors.text.secondary },
  }),
});
