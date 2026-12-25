import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Field, Input, Select, useStyles2 } from '@grafana/ui';
import React, { useState } from 'react';
import { clock, spoken, valued } from '../format';
import { asToml, Draft, START, UNIT } from '../rule';
import type { RuleRow, Severity } from '../types';
import { PageProps } from '../components/Shell';
import { Choice, CopyButton, Loading, Locked, Mark, Nothing, Trouble, useLoad } from '../components/ui';

const ORDER = { firing: 0, pending: 1, inactive: 2 };
const STATE = { firing: 'Alarm', pending: 'Waiting', inactive: 'Quiet' };

export function Alerts({ api }: PageProps) {
  const s = useStyles2(styles);
  const rules = useLoad(() => api.rules(), [api.source.uid], 15_000);
  const rows = [...(rules.value ?? [])].sort((a, b) => ORDER[a.state] - ORDER[b.state]);
  const on = rows.filter((r) => r.state === 'firing').length;
  return (
    <div className={s.split}>
      <section>
        <div className={s.bar}>
          <h2>{rows.length ? (on ? `${on} of ${rows.length} rules raise an alarm` : `All ${rows.length} rules are quiet`) : 'Rules'}</h2>
          <Locked id="oncall">On-call and escalation</Locked>
        </div>
        <Trouble error={rules.error} onRetry={rules.again} />
        {!rules.value && !rules.error && <Loading />}
        {rules.value && !rows.length && (
          <Nothing title="No rules yet">
            <p>
              LogLens tells problems without any rule. Rules are for limits that you set yourself. Put one from the right side into{' '}
              <code>loglens-alerts.toml</code> and start the server with <code>--rules loglens-alerts.toml</code>.
            </p>
          </Nothing>
        )}
        {rows.map((r) => (
          <Rule key={r.name} r={r} />
        ))}
      </section>
      <Builder api={api} />
    </div>
  );
}

function Rule({ r }: { r: RuleRow }) {
  const s = useStyles2(styles);
  return (
    <div className={s.rule}>
      <Mark of={r.state === 'inactive' ? 'ok' : r.state === 'pending' ? 'notice' : (r.labels.severity as Severity)} />
      <div>
        <strong>{r.name}</strong>
        <code>
          {r.when || r.query}
          {r.duration > 0 && `, for ${spoken(r.duration)}`}
        </code>
        {r.alerts.map((a, i) => (
          <p key={i}>
            <strong>{valued(Number(a.value), r.unit)}</strong>
            {labels(a.labels)}, since {clock(Date.parse(a.activeAt) / 1000)}
          </p>
        ))}
        {r.annotations.runbook_url && /^https?:/.test(r.annotations.runbook_url) && (
          <a href={r.annotations.runbook_url} target="_blank" rel="noopener noreferrer">
            Runbook
          </a>
        )}
        {r.lastError && <p className={s.wrong}>{r.lastError}</p>}
      </div>
      <span className={s.dim}>{STATE[r.state]}</span>
    </div>
  );
}

function labels(all: Record<string, string>): string {
  const own = Object.entries(all).filter(([k, v]) => !['alertname', 'severity'].includes(k) && v !== 'machine');
  return own.length ? ` in ${own.map(([, v]) => v).join(', ')}` : '';
}

function Builder({ api }: { api: PageProps['api'] }) {
  const s = useStyles2(styles);
  const [d, set] = useState<Draft>({ measure: 'p99', above: true, value: '800', app: '', wait: '5m', severity: 'error' });
  const { value } = useLoad(() => Promise.all([api.measures(), api.apps().catch(() => [])]), [api.source.uid]);
  const measures = value?.[0].measures ?? [];
  const measure = measures.find((m) => m.name === d.measure);
  const pick = (name: string) => {
    const [v, above, wait] = START[name] ?? ['', true, '5m'];
    set({ ...d, measure: name, value: v, above, wait });
  };
  const text = asToml(d, measure);
  return (
    <section>
      <div className={s.bar}>
        <h2>Write a rule</h2>
        <Locked id="forecast">Limits that adjust themselves</Locked>
      </div>
      <div className={s.form}>
        <Field label="What" description={measure?.about}>
          <Select
            aria-label="What"
            options={measures.map((m) => ({ value: m.name, label: m.name, description: m.about }))}
            value={d.measure}
            onChange={(v) => v.value && pick(v.value)}
          />
        </Field>
        <div className={s.two}>
          <Field label="Limit">
            <div className={s.limit}>
              <Choice
                label="Direction"
                value={d.above ? 'above' : 'below'}
                options={[
                  { value: 'above', label: 'above' },
                  { value: 'below', label: 'below' },
                ]}
                onChange={(v) => set({ ...d, above: v === 'above' })}
              />
              <Input
                type="number"
                aria-label="Limit"
                width={14}
                value={d.value}
                suffix={measure && UNIT[measure.unit]}
                onChange={(e) => set({ ...d, value: e.currentTarget.value })}
              />
            </div>
          </Field>
          <Field label="For at least">
            <Choice
              label="For at least"
              value={d.wait}
              options={['0s', '2m', '5m', '10m'].map((v) => ({ value: v, label: v === '0s' ? 'at once' : v }))}
              onChange={(v) => set({ ...d, wait: v })}
            />
          </Field>
        </div>
        <div className={s.two}>
          <Field label="Service">
            <Select
              aria-label="Service"
              isClearable
              placeholder="All"
              width={26}
              options={(value?.[1] ?? []).map((a) => ({ value: a, label: a }))}
              value={d.app || null}
              onChange={(v) => set({ ...d, app: v?.value ?? '' })}
            />
          </Field>
          <Field label="How bad">
            <Choice
              label="How bad"
              value={d.severity}
              options={['warning', 'error', 'critical'].map((v) => ({ value: v, label: v }))}
              onChange={(v) => set({ ...d, severity: v })}
            />
          </Field>
        </div>
      </div>
      <pre className={s.toml}>{text}</pre>
      <div className={s.foot}>
        <CopyButton text={() => text}>Copy the rule</CopyButton>
        <span className={s.dim}>
          Paste it into <code>loglens-alerts.toml</code>. The server reads the file again by itself, no restart is needed.
        </span>
      </div>
    </section>
  );
}

const styles = (t: GrafanaTheme2) => ({
  dim: css({ color: t.colors.text.secondary, fontSize: t.typography.bodySmall.fontSize }),
  wrong: css({ '&&': { color: t.colors.error.text } }),
  split: css({
    display: 'grid',
    gridTemplateColumns: 'minmax(0, 1.15fr) minmax(0, 1fr)',
    gap: t.spacing(6),
    alignItems: 'start',
    [t.breakpoints.down('lg')]: { gridTemplateColumns: 'minmax(0, 1fr)' },
  }),
  bar: css({
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: t.spacing(1),
    paddingBottom: t.spacing(1),
    borderBottom: `1px solid ${t.colors.border.medium}`,
    h2: { fontSize: t.typography.h4.fontSize, margin: 0 },
  }),
  rule: css({
    display: 'grid',
    gridTemplateColumns: 'auto minmax(0, 1fr) auto',
    gap: t.spacing(1.5),
    padding: t.spacing(1.5, 0),
    borderBottom: `1px solid ${t.colors.border.weak}`,
    '& > svg': { marginTop: 4 },
    '& > div > strong': { display: 'block', fontWeight: 500 },
    'p strong': { fontWeight: 500 },
    code: { background: 'none', border: 0, margin: 0, padding: 0, color: t.colors.text.secondary, overflowWrap: 'anywhere', whiteSpace: 'normal' },
    p: { margin: t.spacing(0.5, 0, 0) },
    a: { color: t.colors.text.link },
  }),
  form: css({ paddingTop: t.spacing(2) }),
  two: css({ display: 'flex', flexWrap: 'wrap', columnGap: t.spacing(3) }),
  limit: css({ display: 'flex', gap: t.spacing(1) }),
  toml: css({ background: t.colors.background.secondary, border: 0, padding: t.spacing(2), margin: 0, fontSize: 13 }),
  foot: css({ display: 'flex', flexWrap: 'wrap', gap: t.spacing(1.5), alignItems: 'center', marginTop: t.spacing(1.5) }),
});
