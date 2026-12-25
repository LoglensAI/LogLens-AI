import { AppRootProps } from '@grafana/data';
import React from 'react';
import { PageProps, Query, Shell } from './components/Shell';
import { Alerts } from './pages/Alerts';
import { Logs } from './pages/Logs';
import { Now } from './pages/Now';
import { Pipeline } from './pages/Pipeline';
import { Problems } from './pages/Problems';

const PAGES: Record<string, { title: string; Page: React.ComponentType<PageProps>; spans?: boolean }> = {
  now: { title: 'Now', Page: Now },
  problems: { title: 'Problems', Page: Problems },
  logs: { title: 'Logs', Page: Logs },
  alerts: { title: 'Alert rules', Page: Alerts, spans: false },
};

export function App({ path, query }: AppRootProps) {
  const name = path.replace(/\/+$/, '').split('/').pop() ?? '';
  const q = query as unknown as Query;
  if (name === 'pipeline') {
    return (
      <Shell title="In the pipeline" query={q} spans={false} always>
        {() => <Pipeline />}
      </Shell>
    );
  }
  const { title, Page, spans } = PAGES[name] ?? PAGES.now;
  return (
    <Shell title={title} query={q} spans={spans}>
      {(props) => <Page {...props} />}
    </Shell>
  );
}
