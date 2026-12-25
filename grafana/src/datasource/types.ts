import { DataQuery, DataSourceJsonData } from '@grafana/data';

export type Kind = 'logs' | 'count' | 'patterns' | 'problems' | 'services' | 'metric';

export interface LogLensQuery extends DataQuery {
  kind: Kind;
  /** A log search, or PromQL when the kind is "metric". */
  text?: string;
  app?: string;
  legend?: string;
  limit?: number;
}

export interface Options extends DataSourceJsonData {
  httpHeaderName1?: string;
}

export interface Secrets {
  httpHeaderValue1?: string;
}
