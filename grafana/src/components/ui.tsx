import { css, cx, keyframes } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Alert, Button, Icon, LinkButton, Modal, useStyles2, useTheme2 } from '@grafana/ui';
import React, { ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import { reason } from '../api';
import { plural } from '../format';
import { Coming, coming } from '../premium';
import type { Points, Service, Severity } from '../types';

export function colorOf(theme: GrafanaTheme2, severity: Severity | Service['status']): string {
  switch (severity) {
    case 'critical':
    case 'error':
      return theme.colors.error.main;
    case 'warning':
      return theme.colors.warning.main;
    case 'ok':
      return theme.colors.success.main;
    default:
      return theme.colors.text.secondary;
  }
}

/** Loads something, again after `every` ms, and keeps the last good answer on the screen meanwhile. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[], every = 0) {
  const [state, set] = useState<{ value?: T; error?: string; loading: boolean }>({ loading: true });
  const [turn, setTurn] = useState(0);
  const again = useCallback(() => setTurn((t) => t + 1), []);
  const last = useRef<string>('');
  useEffect(() => {
    let there = true;
    const key = JSON.stringify(deps);
    const fresh = key !== last.current;
    last.current = key;
    set((s) => ({ ...s, loading: true, value: fresh ? undefined : s.value }));
    load().then(
      (value) => there && set({ value, loading: false }),
      (error) => there && set((s) => ({ value: s.value, error: reason(error), loading: false }))
    );
    const timer = every ? setTimeout(() => document.visibilityState !== 'hidden' && again(), every) : undefined;
    const seen = () => every && document.visibilityState === 'visible' && again();
    document.addEventListener('visibilitychange', seen);
    return () => {
      there = false;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', seen);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, turn, every]);
  return { ...state, again };
}

export function Trouble({ error, onRetry }: { error?: string; onRetry?: () => void }) {
  if (!error) {
    return null;
  }
  return (
    <Alert title="No answer from LogLens" severity="warning" buttonContent={onRetry && 'Try again'} onRemove={onRetry}>
      {error}
    </Alert>
  );
}

const MARK: Record<Severity | 'ok', string> = {
  critical: 'M6 .6 11.4 11H.6z',
  error: 'M6 .8 11.2 6 6 11.2.8 6z',
  warning: 'M1.6 1.6h8.8v8.8H1.6z',
  notice: 'M6 1.2a4.8 4.8 0 1 0 0 9.6 4.8 4.8 0 0 0 0-9.6zm0 2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6z',
  ok: 'M6 1.2a4.8 4.8 0 1 0 0 9.6 4.8 4.8 0 0 0 0-9.6z',
};

/** Severity as shape and colour: a triangle, a diamond, a square, a ring. */
export function Mark({ of, size = 12 }: { of: Severity | Service['status']; size?: number }) {
  const theme = useTheme2();
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" role="img" aria-label={of} style={{ flex: 'none' }}>
      <title>{of}</title>
      <path d={MARK[of]} fill={colorOf(theme, of)} />
    </svg>
  );
}

export function Spark({ points, color, width = 120, height = 28, label }: {
  points: Points; color?: string; width?: number; height?: number; label: string;
}) {
  const theme = useTheme2();
  if (points.length < 2) {
    return <span style={{ color: theme.colors.text.disabled, fontSize: 12 }}>no data</span>;
  }
  const from = points[0][0];
  const wide = points[points.length - 1][0] - from || 1;
  const top = Math.max(...points.map((p) => p[1]), 1e-9);
  const at = points.map(([t, v]) => [((t - from) / wide) * (width - 4) + 2, height - 3 - (v / top) * (height - 6)]);
  const line = at.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join('');
  const c = color ?? theme.colors.text.secondary;
  return (
    <svg width={width} height={height} role="img" aria-label={label}>
      <title>{label}</title>
      <path d={`${line}L${width - 2} ${height}L2 ${height}Z`} fill={c} opacity={0.12} />
      <path d={line} fill="none" stroke={c} strokeWidth={1.5} strokeLinejoin="round" />
      <circle cx={at[at.length - 1][0]} cy={at[at.length - 1][1]} r={2} fill={c} />
    </svg>
  );
}

export function Choice<T extends string | number>({ value, options, onChange, label }: {
  value: T; options: Array<{ value: T; label: ReactNode; title?: string }>; onChange: (v: T) => void; label: string;
}) {
  const s = useStyles2(styles);
  return (
    <div className={s.choice} role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} role="radio" aria-checked={o.value === value} title={o.title} type="button" onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Nothing({ title, children, good }: { title: string; children?: ReactNode; good?: boolean }) {
  const s = useStyles2(styles);
  return (
    <div className={s.nothing}>
      <Icon name={good ? 'check-circle' : 'info-circle'} size="xl" className={good ? s.good : s.dim} />
      <div>
        <h4>{title}</h4>
        <div className={s.dim}>{children}</div>
      </div>
    </div>
  );
}

const breathe = keyframes({ '0%, 100%': { opacity: 0.45 }, '50%': { opacity: 0.8 } });

export function Loading({ rows = 4 }: { rows?: number }) {
  const s = useStyles2(styles);
  return (
    <div aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className={s.bone} style={{ width: `${96 - ((i * 17) % 34)}%` }} />
      ))}
    </div>
  );
}

/** A feature of the paid version: visible, marked, and honest about not being there yet. */
export function Locked({ id, children, className }: { id: string; children?: ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  const s = useStyles2(styles);
  const it = coming(id);
  return (
    <>
      <button type="button" className={cx(s.locked, className)} onClick={() => setOpen(true)} aria-haspopup="dialog">
        <Icon name="lock" size="sm" />
        <span>{children ?? it.title}</span>
      </button>
      {open && <ComingDialog it={it} onClose={() => setOpen(false)} />}
    </>
  );
}

export function ComingDialog({ it, onClose }: { it: Coming; onClose: () => void }) {
  const s = useStyles2(styles);
  return (
    <Modal title={it.title} isOpen onDismiss={onClose} className={s.dialog}>
      <p className={s.lead}>{it.line}</p>
      <ul className={s.brings}>
        {it.brings.map((b) => (
          <li key={b}>
            <Icon name="check" size="sm" /> <span>{b}</span>
          </li>
        ))}
      </ul>
      <dl className={s.state}>
        <dt>In the pipeline</dt>
        <dd>This is being built for LogLens Premium. It can’t be bought or used yet, and there is no fixed date.</dd>
        <dt>What you have today</dt>
        <dd>{it.today}</dd>
      </dl>
      <Modal.ButtonRow>
        <Button variant="secondary" fill="outline" onClick={onClose}>
          Close
        </Button>
        <LinkButton
          href={`https://github.com/LoglensAI/LogLens-AI/issues/new?template=premium_request.yml&title=${encodeURIComponent(`I want this in Grafana: ${it.title}`)}`}
          target="_blank"
          rel="noopener noreferrer"
          icon="external-link-alt"
        >
          Tell us you want this
        </LinkButton>
      </Modal.ButtonRow>
    </Modal>
  );
}

export function copy(text: string): Promise<void> {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text);
  }
  // Grafana is often opened over plain http, where the clipboard is closed to pages.
  const area = document.createElement('textarea');
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  document.execCommand('copy');
  area.remove();
  return Promise.resolve();
}

export function CopyButton({ text, children }: { text: () => string; children: string }) {
  const [done, setDone] = useState(false);
  useEffect(() => {
    const timer = done ? setTimeout(() => setDone(false), 1800) : undefined;
    return () => clearTimeout(timer);
  }, [done]);
  return (
    <Button variant="secondary" size="sm" icon={done ? 'check' : 'copy'} onClick={() => copy(text()).then(() => setDone(true))}>
      {done ? 'Copied' : children}
    </Button>
  );
}

export const openWords = (open: Service['open']) =>
  (['critical', 'error', 'warning', 'notice'] as Severity[])
    .filter((s) => open[s])
    .map((s) => plural(open[s] as number, s === 'critical' ? 'critical problem' : s === 'error' ? 'error' : s))
    .join(', ');

export const styles = (t: GrafanaTheme2) => ({
  dim: css({ color: t.colors.text.secondary }),
  good: css({ color: t.colors.success.text }),
  choice: css({
    display: 'inline-flex',
    border: `1px solid ${t.colors.border.medium}`,
    borderRadius: t.shape.radius.default,
    overflow: 'hidden',
    '& > button': {
      all: 'unset',
      boxSizing: 'border-box',
      cursor: 'pointer',
      padding: '5px 11px',
      fontSize: t.typography.bodySmall.fontSize,
      color: t.colors.text.secondary,
      whiteSpace: 'nowrap',
      '&:hover': { color: t.colors.text.primary, background: t.colors.action.hover },
      '&[aria-checked="true"]': { color: t.colors.text.primary, background: t.colors.action.selected, fontWeight: 500 },
      '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: -2 },
      '& + button': { borderLeft: `1px solid ${t.colors.border.weak}` },
    },
  }),
  nothing: css({
    display: 'flex',
    gap: t.spacing(2),
    alignItems: 'flex-start',
    padding: t.spacing(4, 0),
    maxWidth: 620,
    h4: { margin: t.spacing(0, 0, 0.5) },
  }),
  bone: css({
    height: 18,
    margin: t.spacing(1.5, 0),
    borderRadius: t.shape.radius.default,
    background: t.colors.background.secondary,
    '@media (prefers-reduced-motion: no-preference)': { animation: `${breathe} 1.6s ease-in-out infinite` },
  }),
  locked: css({
    all: 'unset',
    boxSizing: 'border-box',
    cursor: 'pointer',
    display: 'inline-flex',
    alignItems: 'center',
    gap: t.spacing(0.75),
    padding: '4px 10px',
    fontSize: t.typography.bodySmall.fontSize,
    color: t.colors.text.secondary,
    border: `1px dashed ${t.colors.border.medium}`,
    borderRadius: t.shape.radius.default,
    '&:hover': { color: t.colors.text.primary, borderColor: t.colors.border.strong },
    '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: 1 },
  }),
  dialog: css({ width: 'min(560px, 94vw)' }),
  lead: css({ fontSize: t.typography.h5.fontSize, lineHeight: 1.5 }),
  brings: css({
    listStyle: 'none',
    margin: t.spacing(2, 0),
    li: { display: 'flex', gap: t.spacing(1), alignItems: 'baseline', padding: t.spacing(0.5, 0) },
    svg: { color: t.colors.success.text, flex: 'none' },
  }),
  state: css({
    margin: 0,
    padding: t.spacing(2),
    background: t.colors.background.secondary,
    borderRadius: t.shape.radius.default,
    dt: { fontWeight: t.typography.fontWeightMedium },
    dd: { margin: t.spacing(0, 0, 1.5), color: t.colors.text.secondary, '&:last-child': { marginBottom: 0 } },
  }),
});
