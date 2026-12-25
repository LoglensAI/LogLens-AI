import { QueryEditorProps } from '@grafana/data';
import { InlineField, InlineFieldRow, Input, Select } from '@grafana/ui';
import React, { useEffect, useState } from 'react';
import { LogLensSource } from './datasource';
import type { Kind, LogLensQuery, Options } from './types';

const KINDS: Array<{ value: Kind; label: string; description: string }> = [
  { value: 'logs', label: 'Log lines', description: 'The lines that fit a search' },
  { value: 'count', label: 'Number of lines', description: 'How many lines fit, over time' },
  { value: 'patterns', label: 'Patterns', description: 'The same message once, with how often' },
  { value: 'problems', label: 'Problems', description: 'What is wrong, with file and line' },
  { value: 'services', label: 'Services', description: 'Every service with its status' },
  { value: 'metric', label: 'Metric', description: 'PromQL on the metrics of LogLens' },
];

export function QueryEditor({ query, onChange, onRunQuery, datasource }: QueryEditorProps<LogLensSource, LogLensQuery, Options>) {
  const kind = query.kind ?? 'logs';
  const [apps, setApps] = useState<string[]>([]);
  useEffect(() => {
    datasource.api.apps().then(setApps, () => setApps([]));
  }, [datasource]);
  const set = (part: Partial<LogLensQuery>, run = true) => {
    onChange({ ...query, kind, ...part });
    if (run) {
      onRunQuery();
    }
  };
  return (
    <InlineFieldRow>
      <InlineField label="Show">
        <Select width={22} options={KINDS} value={kind} onChange={(v) => set({ kind: v.value })} aria-label="Show" />
      </InlineField>
      {kind !== 'metric' && kind !== 'services' && (
        <InlineField label="Service">
          <Select
            width={22}
            isClearable
            allowCustomValue
            placeholder="All"
            aria-label="Service"
            options={apps.map((a) => ({ value: a, label: a }))}
            value={query.app || null}
            onChange={(v) => set({ app: v?.value ?? '' })}
          />
        </InlineField>
      )}
      {kind !== 'services' && (
        <InlineField label={kind === 'metric' ? 'PromQL' : 'Search'} grow>
          <Input
            value={query.text ?? ''}
            placeholder={kind === 'metric' ? 'sum by (app) (rate(log_lines_total[5m]))' : 'timeout "db 1" -retry level:error'}
            onChange={(e) => set({ text: e.currentTarget.value }, false)}
            onBlur={onRunQuery}
            onKeyDown={(e) => e.key === 'Enter' && onRunQuery()}
          />
        </InlineField>
      )}
      {(kind === 'metric' || kind === 'count') && (
        <InlineField label="Legend">
          <Input width={18} value={query.legend ?? ''} placeholder="{{app}}" onChange={(e) => set({ legend: e.currentTarget.value }, false)} onBlur={onRunQuery} />
        </InlineField>
      )}
    </InlineFieldRow>
  );
}
