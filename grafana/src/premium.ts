import type { IconName } from '@grafana/data';

/** What the paid version will bring to Grafana. None of it exists for users yet, and the page says so. */
export interface Coming {
  id: string;
  title: string;
  icon: IconName;
  line: string;
  brings: string[];
  today: string;
}

export const COMING: Coming[] = [
  {
    id: 'incidents',
    title: 'One incident instead of forty alerts',
    icon: 'layer-group',
    line: 'Problems that belong together become one incident with a timeline, an owner and a status.',
    brings: [
      'Services that fail because of each other are grouped, with the first one on top',
      'Who takes it, what was tried, and when it was over',
      'A finished write-up of the incident, ready to edit',
    ],
    today: 'Problems are listed one by one, and the lanes on the first page show which service broke first.',
  },
  {
    id: 'cause',
    title: 'Likely causes, with the evidence',
    icon: 'search',
    line: 'Ranked causes for a problem. Each one shows what speaks for it and what speaks against it.',
    brings: [
      'Compares the minutes before the problem with normal days',
      'Connects releases, config changes and restarts to what broke',
      'An explanation in plain words from a model on your own machine, off by default',
    ],
    today: 'You see the failure in plain words, the file and line, and what to look at first.',
  },
  {
    id: 'map',
    title: 'Service map',
    icon: 'sitemap',
    line: 'Which service calls which, drawn from your logs and traces, with the trouble marked on it.',
    brings: [
      'Shows how far a problem has spread, and what will be hit next',
      'Finds the dependency that everybody forgot',
      'Needs no agent in your code',
    ],
    today: 'Lanes put all services under each other on the same time axis.',
  },
  {
    id: 'ask',
    title: 'Ask in plain words',
    icon: 'comment-alt',
    line: '“What changed in checkout after 14:00?” The answer comes with the log lines it is based on.',
    brings: [
      'Runs on your own machines, no log line leaves them',
      'Every sentence links to its lines',
      'Your own AI assistants can ask the same questions',
    ],
    today: 'Search by text, level and field, and patterns that turn thousands of lines into a few.',
  },
  {
    id: 'release',
    title: 'Release check',
    icon: 'code-branch',
    line: 'Compares every new version with the one before, and says within minutes if it is worse.',
    brings: [
      'New errors, slower requests and missing steps for each release',
      'The commit and the person who knows the code',
      'A clear “keep it” or “roll it back”',
    ],
    today: 'New patterns and new errors are told when they appear, without the release they came with.',
  },
  {
    id: 'forecast',
    title: 'Warnings before it breaks',
    icon: 'graph-bar',
    line: 'Disks, queues, memory and error budgets: told hours before they run out.',
    brings: [
      'Learns the week of each service, so Monday morning is no alarm',
      'Says when the limit is reached, not only that it will be',
      'Alert limits that adjust themselves',
    ],
    today: 'Alert rules with fixed limits, and the rule disk_full_in for disks.',
  },
  {
    id: 'oncall',
    title: 'On-call and escalation',
    icon: 'users-alt',
    line: 'Who is called, in which order, and what happens when nobody answers.',
    brings: [
      'Schedules, holidays and handover',
      'Silence for planned work',
      'Two-way Slack, Teams and Jira: solve it there, and it is solved here',
    ],
    today: 'Slack, Teams, PagerDuty, webhook and e-mail messages, chosen for each rule.',
  },
  {
    id: 'fix',
    title: 'Drafted fixes',
    icon: 'edit',
    line: 'A pull request or a ticket, written and waiting. Nothing is changed before you say yes.',
    brings: [
      'The change, the reason for it and a test that proves it',
      'Tickets with file, line, evidence and impact filled in',
      'A record of every proposal and who approved it',
    ],
    today: 'Copy a problem as a ticket text with one click.',
  },
  {
    id: 'teams',
    title: 'Teams, sign-in and audit',
    icon: 'shield',
    line: 'Everybody sees the services that are theirs, and every look at a log is recorded.',
    brings: [
      'Rights for each team and project, single sign-on',
      'Personal data hidden for each role',
      'An audit log that can’t be changed afterwards',
    ],
    today: 'One token for each server, and the rights that Grafana gives to a data source.',
  },
  {
    id: 'history',
    title: 'A year of logs, cheaply',
    icon: 'database',
    line: 'Old logs move to your own bucket (S3, MinIO, Azure, Google) and stay searchable here.',
    brings: [
      'Retention for each service, and legal hold',
      'Sends less to Datadog or Splunk, and shows what that saved',
      'Proof that nothing was changed',
    ],
    today: 'Logs are kept, packed and encrypted, on the disk of the server.',
  },
];

export const coming = (id: string) => COMING.find((c) => c.id === id) as Coming;
