import { DataSourcePlugin } from '@grafana/data';
import { ConfigEditor } from './ConfigEditor';
import { LogLensSource } from './datasource';
import { QueryEditor } from './QueryEditor';
import type { LogLensQuery, Options, Secrets } from './types';

export const plugin = new DataSourcePlugin<LogLensSource, LogLensQuery, Options, Secrets>(LogLensSource)
  .setConfigEditor(ConfigEditor)
  .setQueryEditor(QueryEditor);
