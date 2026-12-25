/** What the LogLens server answers. See src/loglens/application/board.py. */
export type Severity = 'critical' | 'error' | 'warning' | 'notice';

export interface Failure {
  kind: string;
  title: string;
  what: string;
  look: string;
  sure: boolean;
}

export interface Frame {
  file: string;
  line: number | null;
  function: string;
  own: boolean;
}

export interface Stack {
  language: string;
  error: string;
  message: string;
  file: string;
  line: number | null;
  function: string;
  code: string;
  own_code: boolean;
  raised_in: string;
  led_to: string[];
  frames: Frame[];
}

export interface Problem {
  id: string;
  app: string;
  title: string;
  level: string;
  severity: Severity;
  first: number;
  last: number;
  lines: number;
  told: number;
  by: 'loglens' | 'rule' | 'program';
  sort: string;
  why: string[];
  details: string[];
  sample: string;
  failure: Failure | null;
  stack: Stack | null;
  over: boolean;
  open: boolean;
}

export type Points = Array<[number, number]>;

export interface Service {
  app: string;
  last: number;
  stored_lines: number;
  status: 'critical' | 'error' | 'warning' | 'ok';
  open: Partial<Record<Severity, number>>;
  top?: string;
  lines: Points;
  errors: Points;
  requests: Points;
  failed: Points;
  p95: Points;
  lines_now: number | null;
  errors_now: number | null;
  requests_now: number | null;
  failed_now: number | null;
  p95_now: number | null;
}

export interface Pattern {
  level: string;
  severity: Severity;
  pattern: string;
  example: string;
  count: number;
  apps: string[];
  first: number;
  last: number;
  trend: number[];
  problem: boolean;
}

export interface RuleRow {
  name: string;
  query: string;
  duration: number;
  state: 'firing' | 'pending' | 'inactive';
  labels: { severity: string };
  annotations: { summary: string; runbook_url?: string };
  alerts: Array<{ state: string; activeAt: string; value: string; labels: Record<string, string> }>;
  health: string;
  lastError: string;
  when: string;
  app: string;
  unit: Measure['unit'] | '';
}

export interface Measure {
  name: string;
  about: string;
  unit: 'percent' | 'seconds' | 'count' | 'bytes' | 'days';
  window: string;
}

export interface PatternAnswer {
  patterns: Pattern[];
  kinds: number;
  lines: number;
  total: number;
  about: boolean;
}

export type LogLine = [time: number, app: string, text: string];
