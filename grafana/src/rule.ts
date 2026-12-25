import type { Measure } from './types';

export interface Draft {
  measure: string;
  above: boolean;
  value: string;
  app: string;
  wait: string;
  severity: string;
}

export const UNIT: Record<Measure['unit'], string> = { percent: '%', seconds: 'ms', count: '', bytes: 'GB', days: 'd' };

/** Limits that are a fair start for most systems. They are only a start. */
export const START: Record<string, [value: string, above: boolean, wait: string]> = {
  p99: ['800', true, '5m'],
  p95: ['500', true, '5m'],
  error_rate: ['2', true, '5m'],
  burn_rate: ['14.4', true, '2m'],
  error_logs: ['50', true, '0s'],
  cpu: ['85', true, '10m'],
  memory: ['90', true, '5m'],
  disk: ['85', true, '10m'],
  open_files: ['80', true, '5m'],
  certificate: ['14', false, '0s'],
  restarts: ['3', true, '0s'],
  queue: ['1000', true, '10m'],
};

const quoted = (s: string) => JSON.stringify(s);

/** The rule as it stands in loglens-alerts.toml. */
export function asToml(d: Draft, measure?: Measure): string {
  const unit = measure ? UNIT[measure.unit] : '';
  const when = `${d.measure} ${d.above ? '>' : '<'} ${d.value || '0'}${unit}`;
  const name = `${d.app ? `${d.app}: ` : ''}${d.measure.replaceAll('_', ' ')} too ${d.above ? 'high' : 'low'}`;
  return [
    '[[alert]]',
    `name = ${quoted(name)}`,
    `when = ${quoted(when)}`,
    ...(d.app ? [`app = ${quoted(d.app)}`] : []),
    ...(d.wait && d.wait !== '0s' ? [`for = ${quoted(d.wait)}`] : []),
    ...(d.measure === 'burn_rate' ? ['slo = 99.9'] : []),
    `severity = ${quoted(d.severity)}`,
    '',
  ].join('\n');
}
