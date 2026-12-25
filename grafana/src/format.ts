const UNITS: Array<[number, string]> = [
  [86400, 'day'],
  [3600, 'hour'],
  [60, 'minute'],
];

export function spoken(seconds: number): string {
  for (const [size, name] of UNITS) {
    if (seconds >= size) {
      const n = Math.round(seconds / size);
      return `${n} ${name}${n === 1 ? '' : 's'}`;
    }
  }
  return 'less than a minute';
}

export const ago = (time: number) => {
  const s = Date.now() / 1000 - time;
  return s < 45 ? 'just now' : `${spoken(s)} ago`;
};

export function short(n: number | null | undefined, digits = 1): string {
  if (n === null || n === undefined || Number.isNaN(n)) {
    return '–';
  }
  for (const [size, sign] of [[1e9, 'G'], [1e6, 'M'], [1e4, 'k']] as Array<[number, string]>) {
    if (Math.abs(n) >= size) {
      return `${(n / (sign === 'k' ? 1e3 : size)).toFixed(digits)}${sign}`;
    }
  }
  return Number.isInteger(n) || Math.abs(n) >= 100 ? Math.round(n).toLocaleString('en') : n.toFixed(n < 1 ? 2 : digits);
}

export const duration = (s: number | null | undefined) =>
  s === null || s === undefined ? '–' : s < 1 ? `${Math.round(s * 1000)} ms` : `${s.toFixed(s < 10 ? 2 : 0)} s`;

/** A measured value with its unit, as the server names it. */
export function valued(v: number, unit: string): string {
  switch (unit) {
    case 'percent':
      return `${v.toFixed(v < 10 ? 1 : 0)}%`;
    case 'seconds':
      return v >= 120 ? spoken(v) : duration(v);
    case 'bytes':
      return `${short(v)}B`;
    case 'days':
      return `${v.toFixed(0)} days`;
    default:
      return short(v);
  }
}

export function clock(time: number, millis = false): string {
  const d = new Date(time * 1000);
  const two = (n: number) => String(n).padStart(2, '0');
  const day = d.toDateString() === new Date().toDateString() ? '' : `${d.toLocaleDateString('en', { day: 'numeric', month: 'short' })} `;
  return `${day}${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}${millis ? '.' + String(d.getMilliseconds()).padStart(3, '0') : ''}`;
}

export const fileName = (path: string) => path.split(/[/\\]/).pop() ?? path;
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en')} ${n === 1 ? one : many}`;
