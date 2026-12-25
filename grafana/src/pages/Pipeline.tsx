import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Icon, useStyles2 } from '@grafana/ui';
import React, { useState } from 'react';
import { Coming, COMING } from '../premium';
import { ComingDialog } from '../components/ui';

export function Pipeline() {
  const s = useStyles2(styles);
  const [open, setOpen] = useState<Coming | null>(null);
  return (
    <>
      <p className={s.lead}>
        These are being built for LogLens Premium. None of them can be used or bought yet. Everything else in this app is free and stays
        free. Open one to see what it will do, and tell us which one you need first.
      </p>
      <div className={s.list}>
        {COMING.map((c) => (
          <button key={c.id} type="button" onClick={() => setOpen(c)} aria-haspopup="dialog">
            <Icon name={c.icon} size="lg" className={s.icon} />
            <span>
              <strong>{c.title}</strong>
              <span className={s.line}>{c.line}</span>
            </span>
            <Icon name="lock" className={s.lock} title="In the pipeline" />
          </button>
        ))}
      </div>
      {open && <ComingDialog it={open} onClose={() => setOpen(null)} />}
    </>
  );
}

const styles = (t: GrafanaTheme2) => ({
  lead: css({ maxWidth: 680, fontSize: t.typography.h5.fontSize, lineHeight: 1.55, margin: t.spacing(1, 0, 3) }),
  list: css({
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 420px), 1fr))',
    columnGap: t.spacing(5),
    '& > button': {
      all: 'unset',
      boxSizing: 'border-box',
      cursor: 'pointer',
      display: 'grid',
      gridTemplateColumns: 'auto minmax(0, 1fr) auto',
      gap: t.spacing(2),
      padding: t.spacing(2, 1),
      borderTop: `1px solid ${t.colors.border.weak}`,
      '&:hover': { background: t.colors.action.hover },
      '&:focus-visible': { outline: `2px solid ${t.colors.primary.main}`, outlineOffset: -2 },
    },
    strong: { display: 'block', fontWeight: 500, fontSize: t.typography.h5.fontSize, marginBottom: 2 },
  }),
  line: css({ color: t.colors.text.secondary }),
  icon: css({ color: t.colors.text.secondary, marginTop: 2 }),
  lock: css({ color: t.colors.text.disabled, marginTop: 4 }),
});
