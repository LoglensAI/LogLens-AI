import type { Severity } from './types';

const LEVEL =
  /\b(?:(emerg(?:ency)?|alert|crit(?:ical)?|fatal|panic)|(err(?:or)?|severe|failure)|(warn(?:ing)?)|(notice|info(?:rmation)?|debug|trace|verbose|fine))\b/i;

/** The level a line gives itself, from its first part. Empty when it gives none. */
export function levelOf(line: string): Severity | 'info' | '' {
  const m = LEVEL.exec(line.slice(0, 160));
  return !m ? '' : m[1] ? 'critical' : m[2] ? 'error' : m[3] ? 'warning' : 'info';
}

export interface Piece {
  text: string;
  hit?: boolean;
}

/** The words of a search that can be marked in a line: not the levels, not what is excluded. */
export function searched(q: string): string[] {
  const out: string[] = [];
  for (const m of q.matchAll(/(-?)"((?:\\.|[^"\\])*)"|(-?)\/(?:\\.|[^/\\])*\/|(\S+)/g)) {
    if (m[2] !== undefined && !m[1]) {
      out.push(m[2].replace(/\\(.)/g, '$1'));
    } else if (m[4] && !m[4].startsWith('-') && !m[4].toLowerCase().startsWith('level:')) {
      out.push(m[4]);
    }
  }
  return out.filter(Boolean);
}

export function marked(line: string, words: string[]): Piece[] {
  if (!words.length) {
    return [{ text: line }];
  }
  const any = new RegExp(`(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
  return line.split(any).map((text, i) => ({ text, hit: i % 2 === 1 }));
}

/** The fields of a JSON line, or the key=value pairs of any other line. */
export function fieldsOf(line: string): Array<[string, string]> {
  const start = line.indexOf('{');
  if (start >= 0 && line.trimEnd().endsWith('}')) {
    try {
      const flat: Array<[string, string]> = [];
      const walk = (value: unknown, name: string) => {
        if (value && typeof value === 'object' && !Array.isArray(value)) {
          Object.entries(value).forEach(([k, v]) => walk(v, name ? `${name}.${k}` : k));
        } else {
          flat.push([name, typeof value === 'string' ? value : JSON.stringify(value)]);
        }
      };
      walk(JSON.parse(line.slice(start)), '');
      return flat.slice(0, 80);
    } catch {
      // Not JSON after all.
    }
  }
  return [...line.matchAll(/(?:^|[\s,;[(])([A-Za-z_][\w.-]{0,40})=("[^"]*"|[^\s,;\])]+)/g)]
    .slice(0, 80)
    .map((m) => [m[1], m[2].replace(/^"|"$/g, '')]);
}

/** Adds a word to a search, in quotes when it needs them. */
export function withWord(q: string, word: string, minus = false): string {
  const safe = /^[\w.:@-]+$/.test(word) && !word.startsWith('-') ? word : `"${word.replace(/(["\\])/g, '\\$1')}"`;
  return `${q} ${minus ? '-' : ''}${safe}`.trim();
}
