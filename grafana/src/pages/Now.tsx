import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { locationService } from '@grafana/runtime';
import { LinkButton, useStyles2, useTheme2 } from '@grafana/ui';
import React from 'react';
import { duration, plural, short } from '../format';
import type { Problem, Service } from '../types';
import { Lanes } from '../components/Lanes';
import { ProblemRow } from '../components/ProblemView';
import { go, link, PageProps } from '../components/Shell';
import { colorOf, Loading, Locked, Mark, Nothing, Spark, Trouble, useLoad } from '../components/ui';

export function Now({ api, span, query }: PageProps) {
  const s = useStyles2(styles);
  const { value, error, again } = useLoad(
    () => Promise.all([api.overview(span), api.problems(span)]).then(([o, p]) => ({ services: o.services, ...p })),
    [api.source.uid, span],
    20_000
  );
  if (!value) {
    return error ? <Trouble error={error} onRetry={again} /> : <Loading rows={8} />;
  }
  const { services, problems } = value;
  if (!services.length) {
    return (
      <Nothing title="The server is there, but no logs have arrived yet">
        <p>
          Start the agent on a machine with <code>loglens agent --server ADDRESS</code>, or send your logs with any tool that speaks
          OpenTelemetry, Loki or Elasticsearch.
        </p>
        <LinkButton href="https://github.com/LoglensAI/LogLens-AI/blob/main/docs/AGENT.md" target="_blank" rel="noopener noreferrer" variant="secondary">
          How to send logs
        </LinkButton>
      </Nothing>
    );
  }
  const open = problems.filter((p) => p.open && p.by !== 'rule');
  const alarms = problems.filter((p) => p.open && p.by === 'rule');
  const lanes = firstBrokenFirst(services, open).slice(0, 12);
  const show = (p: Problem) => locationService.push(link('problems', { id: p.id }, query));
  return (
    <>
      <Trouble error={error} onRetry={again} />
      <h1 className={s.headline}>{headline(services, open, alarms.length)}</h1>
      <p className={s.dim}>
        A mark is a problem at the moment it began. Red is the part of the log lines that are errors. The service that broke first is often the
        cause.
      </p>
      <Lanes
        services={lanes}
        problems={problems}
        span={span}
        onService={(app) => locationService.push(link('problems', { app }, query))}
        onProblem={show}
      />
      <div className={s.split}>
        <section>
          <div className={s.bar}>
            <h2>Open problems</h2>
            {open.length > 6 && (
              <LinkButton fill="text" size="sm" href={link('problems', {}, query)}>
                Show all {open.length}
              </LinkButton>
            )}
          </div>
          {open.length ? (
            open.slice(0, 6).map((p) => <ProblemRow key={`${p.app}${p.id}`} p={p} onClick={() => show(p)} />)
          ) : (
            <Nothing good title="Nothing is open">
              LogLens keeps watching. New problems appear here by themselves.
            </Nothing>
          )}
          {alarms.length > 0 && <Alarms rows={alarms} href={link('alerts', {}, query)} />}
        </section>
        <section>
          <div className={s.bar}>
            <h2>Services</h2>
            <Locked id="map">Service map</Locked>
          </div>
          <Services services={services} onPick={(app) => locationService.push(link('logs', { app }, query))} />
          {services.length > lanes.length && (
            <p className={s.dim}>The lanes above show the {lanes.length} services with the most trouble.</p>
          )}
        </section>
      </div>
      {span > 86400 && open.length === 0 && (
        <p className={s.dim}>
          Problems without news for six hours count as over. <a onClick={() => go({ span: '86400' })}>Show 24 hours</a>
        </p>
      )}
    </>
  );
}

/** One line for each rule, however many services it speaks about. */
function Alarms({ rows, href }: { rows: Problem[]; href: string }) {
  const s = useStyles2(styles);
  const by = new Map<string, Problem[]>();
  rows.forEach((p) => by.set(p.title, [...(by.get(p.title) ?? []), p]));
  return (
    <div className={s.alarms}>
      <a href={href}>{plural(by.size, 'rule')} of yours {by.size === 1 ? 'raises' : 'raise'} an alarm</a>
      {[...by].map(([title, all]) => (
        <div key={title}>
          <Mark of={all[0].severity} size={10} />
          <span>{title}</span>
          <span className={s.dim}>{all.map((p) => p.app).join(', ')}</span>
        </div>
      ))}
    </div>
  );
}

/** Of the services with errors, the one that broke first stands on top: it is often the cause. */
export function firstBrokenFirst(services: Service[], open: Problem[]): Service[] {
  const began = new Map<string, number>();
  open
    .filter((p) => p.severity === 'critical' || p.severity === 'error')
    .forEach((p) => began.set(p.app, Math.min(p.first, began.get(p.app) ?? Infinity)));
  return [...services].sort((a, b) => (began.get(a.app) ?? 9e12) - (began.get(b.app) ?? 9e12));
}

export function headline(services: Service[], open: Problem[], alarms = 0): string {
  const bad = services.filter((x) => x.status === 'critical' || x.status === 'error');
  if (!open.length && alarms) {
    return `${plural(alarms, 'alarm')} from your rules. LogLens found nothing else.`;
  }
  if (!open.length) {
    return services.length === 1 ? `${services[0].app} runs fine.` : `All ${services.length} services run fine.`;
  }
  const worst = open.filter((p) => p.severity === 'critical' || p.severity === 'error');
  const first = [...(worst.length ? worst : open)].sort((a, b) => a.first - b.first)[0];
  const n = plural(open.length, 'problem');
  if (!bad.length) {
    return `${n} to look at, nothing is broken.`;
  }
  if (bad.length === 1) {
    return `${bad[0].app} needs you. ${n} open.`;
  }
  return `${bad.length} of ${services.length} services need you. It began in ${first.app}.`;
}

function Services({ services, onPick }: { services: Service[]; onPick: (app: string) => void }) {
  const s = useStyles2(styles);
  const theme = useTheme2();
  const http = services.some((x) => x.requests.length);
  return (
    <div className={s.scroll}>
      <table className={s.table}>
        <thead>
          <tr>
            <th>Service</th>
            <th>Log lines</th>
            <th>Errors</th>
            {http && <th title="95% of the requests are faster than this">p95</th>}
          </tr>
        </thead>
        <tbody>
          {services.map((x) => (
            <tr key={x.app} onClick={() => onPick(x.app)}>
              <td>
                <span className={s.service}>
                  <Mark of={x.status} size={10} />
                  <button type="button">{x.app}</button>
                </span>
              </td>
              <td>
                <span className={s.cell}>
                  <Spark points={x.lines} width={90} height={24} label={`Log lines of ${x.app}`} />
                  <span>{x.lines_now === null ? '–' : `${short(x.lines_now)}/min`}</span>
                </span>
              </td>
              <td>
                <span className={s.cell}>
                  {x.errors.some((p) => p[1]) ? (
                    <Spark points={x.errors} width={60} height={24} color={colorOf(theme, 'error')} label={`Errors of ${x.app}`} />
                  ) : null}
                  <span className={x.errors_now ? undefined : s.dim}>{x.errors_now ? `${short(x.errors_now)}/min` : 'none'}</span>
                </span>
              </td>
              {http && <td>{duration(x.p95_now)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const styles = (t: GrafanaTheme2) => ({
  dim: css({ color: t.colors.text.secondary, a: { textDecoration: 'underline', cursor: 'pointer' } }),
  headline: css({ fontSize: 'clamp(24px, 2.6vw, 34px)', fontWeight: 500, letterSpacing: '-0.02em', lineHeight: 1.2, margin: t.spacing(1, 0, 1) }),
  split: css({
    display: 'grid',
    gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)',
    gap: t.spacing(5),
    [t.breakpoints.down('lg')]: { gridTemplateColumns: 'minmax(0, 1fr)' },
  }),
  bar: css({
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    minHeight: 34,
    paddingBottom: t.spacing(1),
    borderBottom: `1px solid ${t.colors.border.medium}`,
    h2: { fontSize: t.typography.h4.fontSize, margin: 0 },
  }),
  alarms: css({
    padding: t.spacing(2, 0),
    '& > a': { display: 'inline-block', marginBottom: t.spacing(1), color: t.colors.text.secondary, '&:hover': { textDecoration: 'underline' } },
    '& > div': { display: 'flex', gap: t.spacing(1), alignItems: 'center', padding: t.spacing(0.5, 0) },
  }),
  scroll: css({ overflowX: 'auto' }),
  table: css({
    width: '100%',
    th: { fontWeight: 400, color: t.colors.text.secondary, fontSize: t.typography.bodySmall.fontSize, padding: t.spacing(1, 1.5, 0.5, 0) },
    td: { padding: t.spacing(0.75, 1.5, 0.75, 0), borderBottom: `1px solid ${t.colors.border.weak}`, whiteSpace: 'nowrap' },
    'tbody tr': { cursor: 'pointer', '&:hover': { background: t.colors.action.hover } },
  }),
  service: css({ display: 'inline-flex', alignItems: 'center', gap: t.spacing(1), button: { all: 'unset', cursor: 'pointer', '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}` } } }),
  cell: css({ display: 'inline-flex', alignItems: 'center', gap: t.spacing(1) }),
});
