import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Input, Select, useStyles2 } from '@grafana/ui';
import React, { useMemo, useState } from 'react';
import { plural } from '../format';
import type { Problem } from '../types';
import { ProblemRow, ProblemView } from '../components/ProblemView';
import { go, PageProps } from '../components/Shell';
import { Choice, Loading, Locked, Nothing, Trouble, useLoad } from '../components/ui';

const LEVELS: Record<string, string[]> = { all: [], bad: ['critical', 'error'], warning: ['warning', 'notice'] };

export const fits = (p: Problem, text: string) => {
  const all = [p.title, p.app, p.sample, p.failure?.title, p.stack?.file, p.stack?.error, ...p.why].join('\n').toLowerCase();
  return text.toLowerCase().split(/\s+/).every((w) => all.includes(w));
};

export function Problems({ api, span, query }: PageProps) {
  const s = useStyles2(styles);
  const [text, setText] = useState('');
  const { value, error, again } = useLoad(() => api.problems(span), [api.source.uid, span], 20_000);
  const state = query.state === 'all' ? 'all' : 'open';
  const level = query.level && LEVELS[query.level] ? query.level : 'all';
  const rows = useMemo(() => {
    const wanted = LEVELS[level];
    return (value?.problems ?? []).filter(
      (p) =>
        (state === 'all' || p.open || p.id === query.id) &&
        (!query.app || p.app === query.app) &&
        (!wanted.length || wanted.includes(p.severity)) &&
        (!text || fits(p, text))
    );
  }, [value, state, level, query.app, query.id, text]);
  if (!value) {
    return error ? <Trouble error={error} onRetry={again} /> : <Loading rows={8} />;
  }
  const found = rows.filter((p) => p.by !== 'rule');
  const alarms = rows.filter((p) => p.by === 'rule');
  const picked = rows.find((p) => p.id === query.id && (!query.app || p.app === query.app)) ?? found[0] ?? alarms[0];
  const apps = [...new Set(value.problems.map((p) => p.app))].sort();
  return (
    <>
      <Trouble error={error} onRetry={again} />
      <div className={s.filters}>
        <Input width={30} placeholder="Text, file or error" aria-label="Filter" value={text} onChange={(e) => setText(e.currentTarget.value)} />
        <Select
          width={24}
          aria-label="Service"
          placeholder="All services"
          isClearable
          options={apps.map((a) => ({ value: a, label: a }))}
          value={query.app ?? null}
          onChange={(v) => go({ app: v?.value, id: undefined })}
        />
        <Choice
          label="Severity"
          value={level}
          options={[
            { value: 'all', label: 'All' },
            { value: 'bad', label: 'Errors' },
            { value: 'warning', label: 'Warnings' },
          ]}
          onChange={(v) => go({ level: v === 'all' ? undefined : v })}
        />
        <Choice
          label="State"
          value={state}
          options={[
            { value: 'open', label: 'Open' },
            { value: 'all', label: 'Also solved' },
          ]}
          onChange={(v) => go({ state: v === 'all' ? 'all' : undefined })}
        />
        <Locked id="incidents">Group into incidents</Locked>
      </div>
      {picked ? (
        <div className={s.split}>
          <nav className={s.list} aria-label={plural(rows.length, 'problem')}>
            {found.map((p) => (
              <ProblemRow key={`${p.app}${p.id}`} p={p} selected={p === picked} onClick={() => go({ id: p.id })} />
            ))}
            {alarms.length > 0 && <h3>Alarms of your rules</h3>}
            {alarms.map((p) => (
              <ProblemRow key={`${p.app}${p.id}`} p={p} selected={p === picked} onClick={() => go({ id: p.id })} />
            ))}
          </nav>
          <ProblemView key={`${picked.app}${picked.id}`} p={picked} api={api} query={query} onDone={again} />
        </div>
      ) : (
        <Nothing good={!text && !query.app && level === 'all'} title={value.problems.length ? 'No problem fits these filters' : 'Nothing is wrong'}>
          {value.problems.length
            ? 'Take a filter away, or choose a longer time.'
            : 'LogLens has told nothing in this time. New problems appear here by themselves.'}
        </Nothing>
      )}
    </>
  );
}

const styles = (t: GrafanaTheme2) => ({
  filters: css({ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: t.spacing(1), marginBottom: t.spacing(2) }),
  split: css({
    display: 'grid',
    gridTemplateColumns: 'minmax(280px, 380px) minmax(0, 1fr)',
    gap: t.spacing(4),
    alignItems: 'start',
    borderTop: `1px solid ${t.colors.border.medium}`,
    '& > article': { paddingTop: t.spacing(2) },
    [t.breakpoints.down('lg')]: { gridTemplateColumns: 'minmax(0, 1fr)' },
  }),
  list: css({
    position: 'sticky',
    top: 0,
    maxHeight: 'calc(100vh - 180px)',
    overflowY: 'auto',
    borderRight: `1px solid ${t.colors.border.weak}`,
    h3: { fontSize: t.typography.body.fontSize, color: t.colors.text.secondary, margin: 0, padding: t.spacing(2.5, 1.5, 1), borderBottom: `1px solid ${t.colors.border.weak}` },
    [t.breakpoints.down('lg')]: { position: 'static', maxHeight: 300, borderRight: 0 },
  }),
});
