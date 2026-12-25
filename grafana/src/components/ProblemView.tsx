import { css, cx } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { config } from '@grafana/runtime';
import { Button, Icon, LinkButton, useStyles2 } from '@grafana/ui';
import React, { useState } from 'react';
import { Api, reason } from '../api';
import { ago, clock, fileName, plural, spoken } from '../format';
import { asTicket } from '../ticket';
import type { Problem, Stack } from '../types';
import { link, Query } from './Shell';
import { CopyButton, Locked, Mark } from './ui';

const WHO = { loglens: 'Found by LogLens', rule: 'Found by a rule of yours', program: 'Sent by the program itself' };

export function ProblemRow({ p, selected, onClick }: { p: Problem; selected?: boolean; onClick: () => void }) {
  const s = useStyles2(styles);
  return (
    <button type="button" className={cx(s.row, selected && s.selected, !p.open && s.closed)} aria-current={selected} onClick={onClick}>
      <span className={s.mark}>
        <Mark of={p.severity} />
      </span>
      <span className={s.what}>
        <strong>{p.failure?.title ?? p.title}</strong>
        <span className={s.under}>{p.failure ? p.title : p.by === 'rule' ? p.details[0] : p.why[0]}</span>
        <span className={s.meta}>
          <span>{p.app}</span>
          {p.stack && <code>{`${fileName(p.stack.file)}${p.stack.line ? `:${p.stack.line}` : ''}`}</code>}
          <span>{p.open ? ago(p.last) : 'over'}</span>
          {p.lines > 1 && <span>{p.lines.toLocaleString('en')}×</span>}
        </span>
      </span>
    </button>
  );
}

export function ProblemView({ p, api, query, onDone }: { p: Problem; api: Api; query: Query; onDone: () => void }) {
  const s = useStyles2(styles);
  const [state, setState] = useState('');
  const may = config.bootData?.user?.orgRole !== 'Viewer';
  const done = () => {
    setState('busy');
    api.done(p).then(
      () => {
        setState('');
        onDone();
      },
      (e) => setState(reason(e))
    );
  };
  const lasted = p.last - p.first;
  return (
    <article className={s.view} aria-label={p.title}>
      <header>
        <div className={s.kind}>
          <Mark of={p.severity} size={14} />
          <span>
            {p.severity} in <a href={link('logs', { app: p.app }, query)}>{p.app}</a>
          </span>
          <span className={s.dim}>{p.open ? 'open' : 'over'}</span>
        </div>
        <h2>{p.failure?.title ?? p.title}</h2>
        {p.failure && <p className={s.said}>{p.title}</p>}
        <p className={s.dim}>
          {lasted > 60 ? `Since ${clock(p.first)}, for ${spoken(lasted)}` : `At ${clock(p.first)}`}
          {`, seen ${plural(p.lines, 'time')}. ${WHO[p.by] ?? ''}${p.over ? '. The rule is quiet again' : ''}.`}
        </p>
        <div className={s.actions}>
          {p.open && may && (
            <Button size="sm" icon="check" disabled={state === 'busy'} onClick={done}>
              Mark as solved
            </Button>
          )}
          <LinkButton size="sm" variant="secondary" icon="list-ul" href={link('logs', { app: p.app, at: String(Math.round(p.last)) }, query)}>
            Logs around it
          </LinkButton>
          <CopyButton text={() => asTicket(p)}>Copy as ticket</CopyButton>
          <Locked id="cause">Likely cause</Locked>
          <Locked id="fix">Draft a fix</Locked>
        </div>
        {state && state !== 'busy' && <p className={s.wrong}>{state}</p>}
      </header>

      {p.failure && (
        <div className={s.words}>
          <section>
            <h3>What this means</h3>
            <p>{p.failure.what}</p>
          </section>
          <section>
            <h3>Look at this first</h3>
            <p>{p.failure.look}</p>
          </section>
        </div>
      )}
      {!p.failure && p.details.length > 0 && !p.stack && (
        <section>
          {p.details.map((d) => (
            <p key={d}>{d}</p>
          ))}
        </section>
      )}

      {p.stack && <Where stack={p.stack} />}

      {p.why.length > 0 && p.by !== 'rule' && (
        <section>
          <h3>Why you are told</h3>
          <ul className={s.why}>
            {p.why.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </section>
      )}

      {p.sample && p.by !== 'rule' && (
        <section>
          <h3>{p.sample.includes('\n') ? 'The log lines' : 'The log line'}</h3>
          <pre className={s.sample}>{p.sample}</pre>
        </section>
      )}
    </article>
  );
}

/** The responsible line big, and the way that led to it below, from the start to the crash. */
function Where({ stack }: { stack: Stack }) {
  const s = useStyles2(styles);
  const [all, setAll] = useState(false);
  const own = stack.frames.filter((f) => f.own);
  const shown = (all || !own.length ? stack.frames : own).slice(0, 40);
  return (
    <section>
      <h3>Where it broke</h3>
      <div className={s.place}>
        <div className={s.file}>
          <Icon name="file-alt" />
          <strong>{stack.file}</strong>
          {stack.line !== null && <span>line {stack.line}</span>}
          {stack.function && <span className={s.dim}>in {stack.function}</span>}
        </div>
        {stack.code && (
          <pre className={s.code}>
            <span>{stack.line ?? ''}</span>
            {stack.code}
          </pre>
        )}
        <p>
          <strong>{stack.error}</strong>
          {stack.message && `: ${stack.message}`}
        </p>
        {stack.raised_in && <p className={s.dim}>The error came up inside {stack.raised_in}, called from this line.</p>}
        {!stack.own_code && <p className={s.dim}>No file of your own is in this trace. This is the closest one.</p>}
        {stack.led_to.length > 0 && <p className={s.dim}>It then led to {stack.led_to.join(', then ')}.</p>}
      </div>
      {stack.frames.length > 1 && (
        <>
          <ol className={s.path}>
            {[...shown].reverse().map((f, i) => (
              <li key={`${f.file}:${f.line}:${i}`} className={cx(!f.own && s.dim, f.file === stack.file && f.line === stack.line && s.last)}>
                <code>
                  {fileName(f.file)}
                  {f.line !== null && `:${f.line}`}
                </code>
                <span title={f.file}>{f.function}</span>
              </li>
            ))}
          </ol>
          {own.length > 0 && own.length < stack.frames.length && (
            <Button size="sm" fill="text" variant="secondary" onClick={() => setAll(!all)}>
              {all ? 'Only my code' : `Show ${plural(stack.frames.length - own.length, 'library call')} too`}
            </Button>
          )}
        </>
      )}
    </section>
  );
}

const styles = (t: GrafanaTheme2) => ({
  dim: css({ color: t.colors.text.secondary }),
  wrong: css({ color: t.colors.error.text, marginTop: t.spacing(1) }),
  row: css({
    all: 'unset',
    boxSizing: 'border-box',
    cursor: 'pointer',
    display: 'flex',
    gap: t.spacing(1.5),
    width: '100%',
    padding: t.spacing(1.5, 1.5),
    borderBottom: `1px solid ${t.colors.border.weak}`,
    '&:hover': { background: t.colors.action.hover },
    '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: -2 },
  }),
  selected: css({ background: t.colors.action.selected, '&:hover': { background: t.colors.action.selected } }),
  closed: css({ opacity: 0.65 }),
  mark: css({ paddingTop: 3 }),
  what: css({
    minWidth: 0,
    flex: 1,
    display: 'flex',
    flexDirection: 'column',
    gap: 2,
    strong: { fontWeight: 500, color: t.colors.text.primary },
  }),
  under: css({ color: t.colors.text.secondary, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }),
  meta: css({
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'baseline',
    columnGap: t.spacing(1.5),
    fontSize: t.typography.bodySmall.fontSize,
    color: t.colors.text.secondary,
    code: { padding: 0, margin: 0, border: 0, background: 'none', color: t.colors.text.link, fontSize: 'inherit' },
  }),
  view: css({
    maxWidth: 860,
    h2: { fontSize: 24, lineHeight: 1.25, margin: t.spacing(0.5, 0, 0.5), overflowWrap: 'anywhere' },
    h3: { fontSize: t.typography.h5.fontSize, fontWeight: 500, margin: t.spacing(0, 0, 1) },
    p: { margin: t.spacing(0, 0, 0.5) },
    '& > section, & > div': { marginTop: t.spacing(3) },
  }),
  kind: css({ display: 'flex', alignItems: 'center', gap: t.spacing(1), a: { textDecoration: 'underline' } }),
  said: css({ fontSize: t.typography.h5.fontSize, overflowWrap: 'anywhere' }),
  actions: css({ display: 'flex', flexWrap: 'wrap', gap: t.spacing(1), marginTop: t.spacing(1.5) }),
  words: css({
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
    gap: t.spacing(3),
    paddingLeft: t.spacing(2),
    borderLeft: `3px solid ${t.colors.primary.main}`,
  }),
  place: css({ background: t.colors.background.secondary, borderRadius: t.shape.radius.default, padding: t.spacing(2) }),
  file: css({
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: t.spacing(1),
    marginBottom: t.spacing(1),
    strong: { overflowWrap: 'anywhere', fontSize: t.typography.h5.fontSize },
  }),
  code: css({
    margin: t.spacing(0, 0, 1.5),
    padding: t.spacing(1.25, 1.5),
    border: 0,
    borderRadius: t.shape.radius.default,
    background: t.isDark ? t.colors.background.canvas : t.colors.background.primary,
    boxShadow: `inset 3px 0 0 ${t.colors.error.main}`,
    fontSize: 14,
    span: { color: t.colors.text.disabled, marginRight: t.spacing(2), userSelect: 'none' },
  }),
  path: css({
    listStyle: 'none',
    margin: t.spacing(1.5, 0, 0.5, 1),
    borderLeft: `1px solid ${t.colors.border.medium}`,
    li: {
      position: 'relative',
      display: 'flex',
      flexWrap: 'wrap',
      alignItems: 'baseline',
      gap: t.spacing(1.5),
      padding: t.spacing(0.5, 0, 0.5, 2),
      '&::before': {
        content: '""',
        position: 'absolute',
        left: -4,
        top: 12,
        width: 7,
        height: 7,
        borderRadius: '50%',
        background: t.colors.border.strong,
      },
    },
    code: { background: 'none', border: 0, margin: 0, padding: 0, minWidth: 180 },
  }),
  last: css({ '&&::before': { background: t.colors.error.main }, code: { color: t.colors.error.text } }),
  why: css({ margin: 0, paddingLeft: t.spacing(2.5) }),
  sample: css({
    margin: 0,
    maxHeight: 340,
    overflow: 'auto',
    padding: t.spacing(1.5),
    border: 0,
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
    background: t.colors.background.secondary,
    fontSize: t.typography.bodySmall.fontSize,
  }),
});
