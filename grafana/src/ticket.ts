import type { Problem } from './types';

/** A problem as text for a ticket, in Markdown. */
export function asTicket(p: Problem): string {
  const when = (t: number) => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const out = [`## ${p.failure?.title ?? p.title} (${p.app})`, ''];
  if (p.failure) {
    out.push(p.title, '', `**What it means:** ${p.failure.what}`, `**Look at this first:** ${p.failure.look}`, '');
  }
  if (p.stack) {
    const s = p.stack;
    out.push(`**Where:** \`${s.file}${s.line === null ? '' : `:${s.line}`}\`${s.function ? ` in \`${s.function}\`` : ''}`);
    out.push(`**Error:** ${s.error}${s.message ? `: ${s.message}` : ''}`, '');
  }
  out.push(`**Seen:** ${p.lines}x, first ${when(p.first)}, last ${when(p.last)}`);
  if (p.why.length) {
    out.push('', '**Why it was told:**', ...p.why.map((w) => `- ${w}`));
  }
  if (p.sample) {
    out.push('', '```', p.sample.replaceAll('```', "'''"), '```');
  }
  return out.join('\n') + '\n';
}
