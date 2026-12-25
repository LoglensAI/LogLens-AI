import { getBackendSrv, getDataSourceSrv, isFetchError } from '@grafana/runtime';
import { lastValueFrom } from 'rxjs';
import type { LogLine, Measure, PatternAnswer, Problem, RuleRow, Service } from './types';

export const APP = 'loglensai-loglens-app';
export const SOURCE = 'loglensai-loglens-datasource';
export const ROOT = `/a/${APP}`;

export interface Source {
  uid: string;
  name: string;
}

export function sources(): Source[] {
  return getDataSourceSrv()
    .getList({ pluginId: SOURCE })
    .map((s) => ({ uid: s.uid, name: s.name }));
}

/** The reason in one sentence, from whatever failed on the way. */
export function reason(error: unknown): string {
  if (isFetchError(error)) {
    const said = error.data?.error ?? error.data?.message;
    if (error.status === 502 || error.status === 504 || error.status === 0) {
      return 'Grafana cannot reach the LogLens server. Is it running, and is the address in the data source right?';
    }
    if (error.status === 401 || error.status === 403) {
      return 'The LogLens server refuses the token. Compare it with LOGLENS_TOKEN of the server.';
    }
    if (error.status === 404) {
      return 'This LogLens server is too old for this page. It needs version 1.0 or newer.';
    }
    return typeof said === 'string' ? said : `The server answered with ${error.status}.`;
  }
  return error instanceof Error ? error.message : String(error);
}

type Values = Record<string, string | number | undefined>;

export class Api {
  constructor(readonly source: Source) {}

  private async ask<T>(path: string, params: Values = {}, body?: unknown): Promise<T> {
    const given = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== ''));
    const answer = await lastValueFrom(
      getBackendSrv().fetch<T>({
        url: `/api/datasources/proxy/uid/${encodeURIComponent(this.source.uid)}${path}`,
        method: body === undefined ? 'GET' : 'POST',
        params: given,
        data: body,
        showErrorAlert: false,
      })
    );
    return answer.data;
  }

  overview(span: number) {
    return this.ask<{ services: Service[]; version: string }>('/v1/overview', { span });
  }

  problems(span: number, app?: string, open?: boolean) {
    return this.ask<{ problems: Problem[]; total: number }>('/v1/problems', { span, app, open: open ? 1 : undefined });
  }

  done(problem: Problem) {
    return this.ask<{ done: boolean }>('/v1/problems/done', {}, { id: problem.id, app: problem.app });
  }

  lines(q: string, app: string, since: number, until: number, limit: number) {
    return this.ask<{ lines: LogLine[] }>('/v1/search', { q, app, since, until, limit });
  }

  count(q: string, app: string, since: number, until: number, step: number) {
    return this.ask<{ count: number; steps: Array<[number, number]> }>('/v1/count', { q, app, since, until, step });
  }

  patterns(q: string, app: string, since: number, until: number) {
    return this.ask<PatternAnswer>('/v1/patterns', { q, app, since, until, limit: 20000 });
  }

  async apps(): Promise<string[]> {
    const found = await this.ask<{ apps: Array<{ app: string }> }>('/v1/apps');
    return found.apps.map((a) => a.app).sort();
  }

  async rules(): Promise<RuleRow[]> {
    const found = await this.ask<{ data: { groups: Array<{ rules: RuleRow[] }> } }>('/api/v1/rules');
    return found.data.groups.flatMap((g) => g.rules);
  }

  measures() {
    return this.ask<{ measures: Measure[] }>('/v1/measures');
  }
}
