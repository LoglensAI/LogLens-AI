import { css } from '@emotion/css';
import { GrafanaTheme2, NavModelItem } from '@grafana/data';
import { PluginPage, locationService } from '@grafana/runtime';
import { LinkButton, Select, useStyles2 } from '@grafana/ui';
import React, { ReactNode, useMemo } from 'react';
import { Api, APP, SOURCE, sources } from '../api';
import { Choice, Nothing } from './ui';

export const SPANS: Array<{ value: number; label: string }> = [
  { value: 900, label: '15 min' },
  { value: 3600, label: '1 h' },
  { value: 6 * 3600, label: '6 h' },
  { value: 86400, label: '24 h' },
  { value: 7 * 86400, label: '7 days' },
];

export type Query = Record<string, string | undefined>;

/** What every page gets: the server, the time span and the rest of the address. */
export interface PageProps {
  api: Api;
  span: number;
  query: Query;
}

export const go = (partial: Query, replace = false) => locationService.partial(partial, replace);

export function link(page: string, query: Query, keep: Query): string {
  const all = { ds: keep.ds, span: keep.span, ...query };
  const text = Object.entries(all)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${encodeURIComponent(v as string)}`)
    .join('&');
  return `/a/${APP}/${page}${text ? `?${text}` : ''}`;
}

export function Shell({ title, query, children, spans = true, always = false }: {
  title: string; query: Query; spans?: boolean; always?: boolean; children: (props: PageProps) => ReactNode;
}) {
  const s = useStyles2(styles);
  const all = useMemo(sources, []);
  const source = all.find((x) => x.uid === query.ds) ?? all[0];
  const api = useMemo(() => source && new Api(source), [source]);
  const span = Number(query.span) || 6 * 3600;
  const nav: NavModelItem = { text: title };
  const tools = (
    <div className={s.tools}>
      {all.length > 1 && (
        <Select
          width={22}
          aria-label="LogLens server"
          options={all.map((x) => ({ value: x.uid, label: x.name }))}
          value={source?.uid}
          onChange={(v) => go({ ds: v.value })}
        />
      )}
      {spans && api && <Choice label="Time" value={span} options={SPANS} onChange={(v) => go({ span: String(v), at: undefined })} />}
    </div>
  );
  return (
    <PluginPage pageNav={nav} actions={tools}>
      <div className={s.body}>
        {api || always ? (
          children({ api, span, query })
        ) : (
          <Nothing title="Connect a LogLens server first">
            <p>Add a data source of the type LogLens. It needs the address of the server and its token, nothing else.</p>
            <LinkButton href={`/connections/datasources/${SOURCE}`} icon="plus">
              Add the data source
            </LinkButton>
          </Nothing>
        )}
      </div>
    </PluginPage>
  );
}

const styles = (t: GrafanaTheme2) => ({
  tools: css({ display: 'flex', flexWrap: 'wrap', gap: t.spacing(1), alignItems: 'center' }),
  body: css({ paddingBottom: t.spacing(6), fontVariantNumeric: 'tabular-nums' }),
});
