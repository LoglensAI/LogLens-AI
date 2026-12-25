import { css } from '@emotion/css';
import { AppPluginMeta, GrafanaTheme2, PluginConfigPageProps } from '@grafana/data';
import { LinkButton, useStyles2 } from '@grafana/ui';
import React, { useMemo } from 'react';
import { Api, ROOT, SOURCE, sources } from '../api';
import { Mark, Nothing, useLoad } from '../components/ui';

/** Plugins → LogLens → Configuration: is a server connected, and does it answer? */
export function Setup(_: PluginConfigPageProps<AppPluginMeta>) {
  const s = useStyles2(styles);
  const all = useMemo(sources, []);
  if (!all.length) {
    return (
      <Nothing title="Connect a LogLens server">
        <p>
          Start one with <code>loglens serve --store</code>, then add it here with its address and token.
        </p>
        <LinkButton href={`/connections/datasources/${SOURCE}`} icon="plus">
          Add the data source
        </LinkButton>
      </Nothing>
    );
  }
  return (
    <div className={s.all}>
      <h3>Connected servers</h3>
      {all.map((x) => (
        <Server key={x.uid} uid={x.uid} name={x.name} />
      ))}
      <LinkButton href={ROOT} icon="heart-rate">
        Open LogLens
      </LinkButton>
    </div>
  );
}

function Server({ uid, name }: { uid: string; name: string }) {
  const s = useStyles2(styles);
  const { value, error, loading } = useLoad(() => new Api({ uid, name }).overview(3600), [uid]);
  return (
    <div className={s.row}>
      <Mark of={error ? 'error' : value ? 'ok' : 'notice'} />
      <div>
        <a href={`/connections/datasources/edit/${uid}`}>{name}</a>
        <div className={s.dim}>
          {error ?? (loading && !value ? 'Asking…' : `LogLens ${value?.version}, ${value?.services.length} services`)}
        </div>
      </div>
    </div>
  );
}

const styles = (t: GrafanaTheme2) => ({
  all: css({ maxWidth: 640 }),
  row: css({
    display: 'flex',
    gap: t.spacing(1.5),
    padding: t.spacing(1.5, 0),
    borderBottom: `1px solid ${t.colors.border.weak}`,
    marginBottom: t.spacing(2),
    a: { fontWeight: 500 },
    svg: { marginTop: 4 },
  }),
  dim: css({ color: t.colors.text.secondary }),
});
