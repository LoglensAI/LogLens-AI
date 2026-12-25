import {
  AnnotationEvent, createDataFrame, DataFrame, DataFrameType, DataFrameView, DataQueryRequest, DataQueryResponse, DataSourceApi, DataSourceInstanceSettings,
  FieldType, LoadingState, LogLevel, MetricFindValue, ScopedVars, TestDataSourceResponse,
} from '@grafana/data';
import { getBackendSrv, getTemplateSrv } from '@grafana/runtime';
import { lastValueFrom, of } from 'rxjs';
import { Api, reason } from '../api';
import { levelOf } from '../lines';
import type { Problem } from '../types';
import type { LogLensQuery, Options } from './types';

const LEVEL: Record<string, LogLevel> = {
  critical: LogLevel.critical, error: LogLevel.error, warning: LogLevel.warning, info: LogLevel.info, '': LogLevel.unknown,
};

type Series = { metric: Record<string, string>; values: Array<[number, string]> };

function asMarks(frame: DataFrame): AnnotationEvent[] {
  const view = new DataFrameView<Record<string, unknown>>(frame);
  return view.toArray().map((r) => ({
    time: Number(r.Began ?? r.First ?? r.timestamp ?? r.Time),
    timeEnd: r.Last === undefined ? undefined : Number(r.Last),
    title: String(r.Problem ?? ''),
    text: String(r.Message ?? r.body ?? ''),
    tags: [r.Service, r.Severity].filter(Boolean).map(String),
  }));
}

export class LogLensSource extends DataSourceApi<LogLensQuery, Options> {
  readonly api: Api;

  constructor(private readonly settings: DataSourceInstanceSettings<Options>) {
    super(settings);
    this.api = new Api({ uid: settings.uid, name: settings.name });
    // Problems as marks in every graph of a dashboard.
    this.annotations = {
      getDefaultQuery: () => ({ kind: 'problems' }),
      processEvents: (_annotation, frames) => of(frames.flatMap(asMarks)),
    };
  }

  getDefaultQuery(): Partial<LogLensQuery> {
    return { kind: 'logs', text: '' };
  }

  filterQuery(q: LogLensQuery): boolean {
    return !q.hide && (q.kind !== 'metric' || !!q.text?.trim());
  }

  getQueryDisplayText(q: LogLensQuery): string {
    return [q.kind, q.app, q.text].filter(Boolean).join(' ');
  }

  interpolateVariablesInQueries(queries: LogLensQuery[], vars: ScopedVars): LogLensQuery[] {
    return queries.map((q) => this.filled(q, vars));
  }

  private filled(q: LogLensQuery, vars: ScopedVars): LogLensQuery {
    const t = getTemplateSrv();
    return { ...q, text: t.replace(q.text ?? '', vars), app: t.replace(q.app ?? '', vars) };
  }

  async query(request: DataQueryRequest<LogLensQuery>): Promise<DataQueryResponse> {
    const from = request.range.from.valueOf() / 1000;
    const to = request.range.to.valueOf() / 1000;
    const step = Math.max(1, Math.round(request.intervalMs / 1000));
    const parts = await Promise.all(
      request.targets
        .filter((q) => this.filterQuery(q))
        .map(async (raw): Promise<{ frames: DataFrame[]; error?: string; refId: string }> => {
          try {
            return { refId: raw.refId, frames: await this.one(this.filled(raw, request.scopedVars), from, to, step, request.maxDataPoints) };
          } catch (e) {
            return { refId: raw.refId, frames: [], error: reason(e) };
          }
        })
    );
    const errors = parts.filter((p) => p.error).map((p) => ({ refId: p.refId, message: p.error }));
    return {
      data: parts.flatMap((p) => p.frames),
      state: errors.length ? LoadingState.Error : LoadingState.Done,
      ...(errors.length ? { errors } : {}),
    };
  }

  private async one(q: LogLensQuery, from: number, to: number, step: number, points = 1000): Promise<DataFrame[]> {
    const { refId, text = '', app = '' } = q;
    switch (q.kind) {
      case 'count': {
        const { steps } = await this.api.count(text, app, from, to, step);
        const at = new Map(steps);
        const times: number[] = [];
        for (let t = Math.floor(from / step) * step; t <= to; t += step) {
          times.push(t);
        }
        return [
          createDataFrame({
            refId,
            name: q.legend || app || 'lines',
            fields: [
              { name: 'Time', type: FieldType.time, values: times.map((t) => t * 1000) },
              { name: q.legend || app || 'lines', type: FieldType.number, values: times.map((t) => at.get(t) ?? 0) },
            ],
          }),
        ];
      }
      case 'patterns': {
        const { patterns } = await this.api.patterns(text, app, from, to);
        return [
          createDataFrame({
            refId,
            name: 'patterns',
            meta: { preferredVisualisationType: 'table' },
            fields: [
              { name: 'Count', type: FieldType.number, values: patterns.map((p) => p.count) },
              { name: 'Level', type: FieldType.string, values: patterns.map((p) => p.level) },
              { name: 'Message', type: FieldType.string, values: patterns.map((p) => p.example) },
              { name: 'Services', type: FieldType.string, values: patterns.map((p) => p.apps.join(', ')) },
              { name: 'First', type: FieldType.time, values: patterns.map((p) => p.first * 1000) },
              { name: 'Last', type: FieldType.time, values: patterns.map((p) => p.last * 1000) },
            ],
          }),
        ];
      }
      case 'problems': {
        const rows = await this.between(app, text, from, to);
        const col = (name: string, type: FieldType, of: (p: Problem) => unknown) => ({ name, type, values: rows.map(of) });
        return [
          createDataFrame({
            refId,
            name: 'problems',
            meta: { preferredVisualisationType: 'table' },
            fields: [
              col('Began', FieldType.time, (p) => p.first * 1000),
              col('Last', FieldType.time, (p) => p.last * 1000),
              col('Service', FieldType.string, (p) => p.app),
              col('Severity', FieldType.string, (p) => p.severity),
              col('Problem', FieldType.string, (p) => p.failure?.title ?? p.title),
              col('Where', FieldType.string, (p) => (p.stack ? `${p.stack.file}${p.stack.line === null ? '' : `:${p.stack.line}`}` : '')),
              col('Message', FieldType.string, (p) => p.title),
              col('Times', FieldType.number, (p) => p.lines),
              col('Open', FieldType.boolean, (p) => p.open),
            ],
          }),
        ];
      }
      case 'services': {
        const { services } = await this.api.overview(Math.max(300, to - from));
        const col = (name: string, type: FieldType, of: (s: (typeof services)[0]) => unknown, unit?: string) => ({
          name, type, values: services.map(of), config: unit ? { unit } : {},
        });
        return [
          createDataFrame({
            refId,
            name: 'services',
            meta: { preferredVisualisationType: 'table' },
            fields: [
              col('Service', FieldType.string, (s) => s.app),
              col('Status', FieldType.string, (s) => s.status),
              col('Open problems', FieldType.number, (s) => Object.values(s.open).reduce((a, b) => a + (b ?? 0), 0)),
              col('Lines per minute', FieldType.number, (s) => s.lines_now),
              col('Errors per minute', FieldType.number, (s) => s.errors_now),
              col('p95', FieldType.number, (s) => s.p95_now, 's'),
              col('Last line', FieldType.time, (s) => s.last * 1000),
            ],
          }),
        ];
      }
      case 'metric': {
        const found = await this.prom<{ result: Series[] }>('query_range', {
          query: text, start: from, end: to, step: Math.max(step, Math.ceil((to - from) / Math.max(points, 100))),
        });
        return found.result.map((series) => {
          const { __name__: name = '', ...labels } = series.metric;
          const plain = q.legend?.replace(/\{\{\s*(\w+)\s*\}\}/g, (_, k) => labels[k] ?? '');
          return createDataFrame({
            refId,
            name: plain || name || text,
            fields: [
              { name: 'Time', type: FieldType.time, values: series.values.map((v) => v[0] * 1000) },
              {
                name: 'Value', type: FieldType.number, labels, values: series.values.map((v) => Number(v[1])),
                config: plain ? { displayNameFromDS: plain } : {},
              },
            ],
          });
        });
      }
      default: {
        const { lines } = await this.api.lines(text, app, from, to, q.limit || 1000);
        const newest = [...lines].reverse();
        return [
          createDataFrame({
            refId,
            name: 'logs',
            meta: { type: DataFrameType.LogLines, preferredVisualisationType: 'logs', custom: { frameType: 'LabeledTimeValues' } },
            fields: [
              { name: 'timestamp', type: FieldType.time, values: newest.map((l) => l[0] * 1000) },
              { name: 'body', type: FieldType.string, values: newest.map((l) => l[2]) },
              { name: 'severity', type: FieldType.string, values: newest.map((l) => { const x = levelOf(l[2]); return LEVEL[x === 'notice' ? 'info' : x]; }) },
              { name: 'labels', type: FieldType.other, values: newest.map((l) => ({ app: l[1] })) },
            ],
          }),
        ];
      }
    }
  }

  private async between(app: string, text: string, from: number, to: number): Promise<Problem[]> {
    const { problems } = await this.api.problems(Math.max(60, Date.now() / 1000 - from), app);
    const words = text.toLowerCase().split(/\s+/).filter(Boolean);
    return problems.filter(
      (p) => p.first <= to && p.last >= from && words.every((w) => `${p.title}\n${p.failure?.title}\n${p.stack?.file}\n${p.severity}`.toLowerCase().includes(w))
    );
  }

  private async prom<T>(path: string, params: Record<string, string | number> = {}): Promise<T> {
    const answer = await lastValueFrom(
      getBackendSrv().fetch<{ status: string; data: T }>({
        url: `/api/datasources/proxy/uid/${encodeURIComponent(this.settings.uid)}/api/v1/${path}`,
        params,
        showErrorAlert: false,
      })
    );
    return answer.data.data;
  }

  /** For dashboard variables: "services", or the values of a label with "label NAME". */
  async metricFindQuery(text: string): Promise<MetricFindValue[]> {
    const label = /^\s*label\s+(\w+)\s*$/.exec(text)?.[1];
    const found = label ? await this.prom<string[]>(`label/${label}/values`) : await this.api.apps();
    return found.map((x) => ({ text: x }));
  }

  async testDatasource(): Promise<TestDataSourceResponse> {
    try {
      const { version, services } = await this.api.overview(3600);
      return { status: 'success', message: `Connected to LogLens ${version}. ${services.length} services have sent logs.` };
    } catch (e) {
      return { status: 'error', message: reason(e) };
    }
  }
}
