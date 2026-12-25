import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2, useTheme2 } from '@grafana/ui';
import React, { useMemo, useState } from 'react';
import { clock, plural, short } from '../format';
import type { Problem, Service } from '../types';
import { colorOf, Mark } from './ui';

interface Props {
  services: Service[];
  problems: Problem[];
  span: number;
  onService: (app: string) => void;
  onProblem: (p: Problem) => void;
}

const CELLS = 48;

/** All services under each other on one time axis: height is the number of log lines, red is the part
 * of them that are errors, and each mark is a problem at the moment it began. The first mark from the
 * left is often the cause of the others. */
export function Lanes({ services, problems, span, onService, onProblem }: Props) {
  const s = useStyles2(styles);
  const theme = useTheme2();
  const [over, setOver] = useState<{ app: string; cell: number } | null>(null);
  const until = Date.now() / 1000;
  const from = until - span;
  const rows = useMemo(
    () =>
      services.map((service) => {
        const cell = (t: number) => Math.min(CELLS - 1, Math.max(0, Math.floor(((t - from) / span) * CELLS)));
        const lines = new Array<number>(CELLS).fill(0);
        const errors = new Array<number>(CELLS).fill(0);
        const n = new Array<number>(CELLS).fill(0);
        for (const [t, v] of service.lines) {
          lines[cell(t)] += v;
          n[cell(t)] += 1;
        }
        for (const [t, v] of service.errors) {
          errors[cell(t)] += v;
        }
        return {
          service,
          cells: lines.map((v, i) => ({ lines: n[i] ? v / n[i] : 0, errors: n[i] ? errors[i] / n[i] : 0 })),
          top: Math.max(...lines.map((v, i) => (n[i] ? v / n[i] : 0)), 1e-9),
          marks: problems.filter((p) => p.app === service.app && p.last >= from),
        };
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [services, problems, span]
  );
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => ({ f, label: f === 1 ? 'now' : clock(from + span * f).replace(/:\d\d$/, '') }));
  return (
    <div className={s.all} onMouseLeave={() => setOver(null)}>
      {rows.map(({ service, cells, top, marks }) => {
        const seen = over?.app === service.app ? cells[over.cell] : null;
        return (
          <div key={service.app} className={s.row}>
            <button type="button" className={s.name} onClick={() => onService(service.app)} title={`Show ${service.app}`}>
              <Mark of={service.status} size={10} />
              <span>{service.app}</span>
            </button>
            <div className={s.lane}>
              <svg viewBox={`0 0 ${CELLS} 30`} preserveAspectRatio="none" aria-hidden="true">
                {cells.map((c, i) => {
                  const h = c.lines ? Math.max(2, Math.sqrt(c.lines / top) * 27) : 0;
                  const bad = c.lines ? Math.min(1, c.errors / c.lines) : 0;
                  const red = bad ? Math.max(3, Math.sqrt(bad) * h) : 0;
                  return (
                    <g key={i} onMouseEnter={() => setOver({ app: service.app, cell: i })}>
                      <rect x={i} y={0} width={1} height={30} fill={over?.cell === i ? theme.colors.action.hover : 'transparent'} />
                      <rect x={i + 0.12} y={30 - h} width={0.76} height={h - red} fill={theme.colors.text.disabled} opacity={0.45} />
                      <rect x={i + 0.12} y={30 - red} width={0.76} height={red} fill={theme.colors.error.main} />
                    </g>
                  );
                })}
              </svg>
              {marks.slice(0, 12).map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={s.mark}
                  style={{ left: `${Math.max(0, Math.min(1, (p.first - from) / span)) * 100}%`, opacity: p.open ? 1 : 0.45 }}
                  title={`${clock(p.first)}: ${p.title}`}
                  aria-label={`${p.severity}: ${p.title}`}
                  onClick={() => onProblem(p)}
                >
                  <Mark of={p.severity} size={13} />
                </button>
              ))}
            </div>
            <div className={s.said} style={{ color: seen?.errors ? colorOf(theme, 'error') : undefined }}>
              {seen
                ? `${clock(from + ((over as { cell: number }).cell / CELLS) * span).replace(/:\d\d$/, '')}  ${short(seen.lines)} lines/min${seen.errors ? `, ${short(seen.errors)} errors` : ''}`
                : service.open && Object.keys(service.open).length
                  ? plural(Object.values(service.open).reduce((a, b) => a + (b ?? 0), 0), 'open problem')
                  : 'fine'}
            </div>
          </div>
        );
      })}
      <div className={s.row} aria-hidden="true">
        <span />
        <div className={s.axis}>
          {ticks.map((t) => (
            <span key={t.f} style={{ left: `${t.f * 100}%`, transform: `translateX(${-t.f * 100}%)` }}>
              {t.label}
            </span>
          ))}
        </div>
        <span />
      </div>
    </div>
  );
}

const styles = (t: GrafanaTheme2) => ({
  all: css({ margin: t.spacing(1, 0, 4) }),
  row: css({
    display: 'grid',
    gridTemplateColumns: 'minmax(110px, 190px) minmax(0, 1fr) 190px',
    gap: t.spacing(2),
    alignItems: 'end',
    '& > :last-child': { textAlign: 'right' },
    [t.breakpoints.down('md')]: { gridTemplateColumns: '110px minmax(0, 1fr)', '& > :last-child': { display: 'none' } },
  }),
  name: css({
    all: 'unset',
    cursor: 'pointer',
    display: 'flex',
    alignItems: 'center',
    gap: t.spacing(1),
    height: 38,
    minWidth: 0,
    span: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
    '&:hover span': { textDecoration: 'underline' },
    '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}` },
  }),
  lane: css({
    position: 'relative',
    height: 38,
    borderBottom: `1px solid ${t.colors.border.weak}`,
    svg: { display: 'block' },
    '& > svg': { position: 'absolute', bottom: 0, width: '100%', height: 30 },
  }),
  mark: css({
    all: 'unset',
    cursor: 'pointer',
    position: 'absolute',
    top: -4,
    marginLeft: -10,
    padding: 3,
    borderRadius: '50%',
    background: t.colors.background.primary,
    zIndex: 1,
    '&:hover': { zIndex: 2, background: t.colors.action.selected },
    '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}` },
  }),
  said: css({ height: 38, lineHeight: '38px', whiteSpace: 'nowrap', fontSize: t.typography.bodySmall.fontSize, color: t.colors.text.secondary }),
  axis: css({
    position: 'relative',
    height: 20,
    marginTop: 4,
    fontSize: t.typography.bodySmall.fontSize,
    color: t.colors.text.secondary,
    span: { position: 'absolute', whiteSpace: 'nowrap' },
  }),
});
