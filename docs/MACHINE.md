[LogLens AI](../README.md) / [Documentation](README.md)

# Machine health: why, guard, verdict, wrapped

Investigate host health and unexpected restarts from operating-system event logs on Windows, Linux and macOS. Use the relevant machine command for local incident diagnosis.

These commands read the event log your computer keeps anyway: Windows (also from inside WSL), Linux and macOS.
They only read, need no administrator rights, and send nothing anywhere. Add `--demo` to see each one on made-up data.

## `loglens why`

Compares the hours before a crash with the normal days of the same computer, and shows what was different.

```bash
loglens why                               # the latest crash of this computer
loglens why --list                        # all crashes; then: loglens why --pick 3
loglens why app.log                       # a log file: fatal lines count as crashes
loglens why app.log --event "503 service" # or name the failure yourself
```

A message is shown as a repeating sign only if it came before at least two crashes of the same kind and is rare on
normal days. If it was seen before one crash only, it is shown as a possible coincidence. If nothing was unusual, or
there is too little history, it says so. Coming before a crash is a strong lead, not proof of the cause.

| Option | What it does |
|---|---|
| `--days N` | How far back to read this computer's log (default 90) |
| `--hours N` | How long before a crash to look (default 6, less for short files) |
| `--json` | For scripts |

## `loglens guard`

Learns the signs that repeat before your crashes and warns when one shows up again, with a desktop notification.

```bash
loglens guard --check     # only show how well it would have worked so far
loglens guard             # keep watching this computer
loglens guard app.log --alert   # watch a log file, also send to Slack, Teams or email
loglens guard --once      # check the last hour; exit code 2 if there is a sign
```

Before it starts, it replays your history: for each crash it uses only what was known before it, and counts how many
it would have warned about and how many false alarms there would have been. If your crashes have no repeating sign,
it does not start, because a warning would be a guess.

## `loglens verdict`

Keep, fix or replace this computer? Looks at battery wear, drive health, memory shortages, overheating, hardware
errors and crashes, and gives the evidence for each finding. On Windows it tells apart how the computer went down
(blue screen, power button held, while asleep, power lost or frozen) and whether a disk error came from a built-in
drive or from another one, such as a USB drive or the virtual disk of WSL. It cannot see a cracked screen or liquid damage.

## `loglens wrapped`

Your computer's year as a card: crashes, the longest calm stretch, which program fell over most and when. Saved as one
HTML file with a "Save as image" button. The card says how many days of logs it is based on, because computers delete
old logs. Use `--hide-names` to leave out program names.

## Limits

* Windows and Linux keep a few weeks to months of history, depending on their settings.
* On macOS only the last three days of messages are read, because the log is very large. That is usually too little
  for `why` and `guard`.
* On Linux some events are visible to `sudo` or the `systemd-journal` group only.
