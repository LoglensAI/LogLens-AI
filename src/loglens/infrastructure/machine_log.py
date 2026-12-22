"""Read a computer's own event log: Windows (also from WSL), Linux and macOS.

Only warnings and errors are read, plus the records of crashes. Read-only, no
administrator rights needed; without them some systems show fewer events.
"""

from __future__ import annotations

import json
import os
import platform
import re
import time
from dataclasses import dataclass, field, replace
from glob import glob

from loglens.infrastructure.shell import in_wsl, powershell, run


@dataclass(frozen=True)
class Record:
    time: float  # seconds since 1970
    source: str
    code: str  # event number, where the system has one
    text: str
    crash: str = ""  # what kind of crash this records, if it does
    log: str = ""  # which of the system's logs it is from


@dataclass
class MachineLog:
    system: str
    records: list[Record] = field(default_factory=list)
    problem: str = ""


# Time, provider, event number and the first values are quick to read. The full
# message is slow, so it is fetched later and only where it is shown.
# Event 41 only says that Windows was not shut down. Its named values say how.
STOP_VALUES = r"""
function StopValues($e) {
  $h = @{}
  foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
  $button = $h['PowerButtonTimestamp']
  if ($h['LongPowerButtonPressDetected'] -eq 'true') { $button = 1 }
  $sleep = $h['SleepInProgress']
  if ($h['ConnectedStandbyInProgress'] -eq 'true') { $sleep = 1 }
  "code=$($h['BugcheckCode']) button=$button sleep=$sleep"
}
"""

_WINDOWS = (
    STOP_VALUES
    + r"""
$since = (Get-Date).AddDays(-__DAYS__)
$epoch = [datetime]::new(1970,1,1,0,0,0,[System.DateTimeKind]::Utc)
$out = foreach ($log in 'System','Application') {
  Get-WinEvent -FilterHashtable @{ LogName=$log; Level=1,2,3; StartTime=$since } -MaxEvents 30000 |
  ForEach-Object {
    if ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') { $v = @(StopValues $_) }
    else { $v = @($_.Properties | Select-Object -First 3 | ForEach-Object { "$($_.Value)" -replace '[\t\r\n]+',' ' }) }
    $v = @($v | ForEach-Object { if ($_.Length -gt 80) { $_.Substring(0,80) } else { $_ } })
    "{0}`t{1}`t{2}`t$log`t{3}" -f [math]::Round(($_.TimeCreated.ToUniversalTime() - $epoch).TotalSeconds, 1).ToString([cultureinfo]::InvariantCulture), $_.ProviderName, $_.Id, ($v -join ' | ')
  }
}
$out
"""
)
_WINDOWS_MESSAGE = r"""
$e = Get-WinEvent -FilterHashtable @{ LogName='System','Application'; ProviderName='__PROVIDER__'; Id=__ID__ } -MaxEvents 1
if ($e) { ($e.Message -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) }
"""


STOPPED = {
    "bluescreen": "the computer crashed with a blue screen",
    "button": "the power button was held until it switched off",
    "sleep": "the computer went down while asleep",
    "power": "the computer lost power or froze",
}


def how_it_stopped(values: str) -> str:
    """Key of :data:`STOPPED` for the values of a Windows event 41."""
    found = dict(re.findall(r"(\w+)=(\w*)", values))
    for key, name in (("code", "bluescreen"), ("button", "button"), ("sleep", "sleep")):
        if found.get(key, "0") not in ("", "0", "false", "0x0"):
            return name
    return "power"


def _windows_crash(provider: str, code: str, values: list[str]) -> str:
    app = os.path.basename(values[0].replace("\\", "/")) if values else ""
    if provider == "Microsoft-Windows-Kernel-Power" and code == "41":
        return STOPPED[how_it_stopped(" ".join(values))]
    if provider == "Application Error" and code == "1000" and app:
        return f"{app} crashed"
    if provider == "Application Hang" and code == "1002" and app:
        return f"{app} stopped responding"
    return ""


def parse_windows(text: str) -> list[Record]:
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        try:
            when, provider, code = float(parts[0]), parts[1], parts[2]
        except (ValueError, IndexError):
            continue
        name = parts[3] if len(parts) > 3 else ""
        values = [v.strip() for v in "\t".join(parts[4:]).split(" | ")]
        crash = _windows_crash(provider, code, values)
        detail = " ".join(v for v in values[:2] if v and not re.fullmatch(r"[\d{}.x-]+", v))
        out.append(Record(when, provider, code, detail[:120], crash, name))
    out.sort(key=lambda r: r.time)
    return _date_power_losses(out)


def _date_power_losses(records: list[Record]) -> list[Record]:
    """Windows notes a power loss at the *next* start. Move it to when it happened.

    The last event before the restart is the closest known time.
    """
    out = []
    for i, r in enumerate(records):
        if r.source == "Microsoft-Windows-Kernel-Power" and r.crash:
            before = next((p for p in reversed(records[:i]) if p.time < r.time - 180), None)
            if before is not None:
                r = replace(r, time=before.time + 6.0)
        out.append(r)
    return sorted(out, key=lambda r: r.time)


_CLEAN_END = re.compile(
    r"systemd-shutdown|Reached target .*(?:Power-Off|Reboot|Shutdown|Halt)|Journal stopped|"
    r"Shutting down|System is (?:rebooting|powering down)",
    re.IGNORECASE,
)


def _linux_crash(source: str, text: str) -> str:
    m = re.search(r"Process \d+ \((.+?)\) of user \d+ (?:dumped core|terminated abnormally)", text)
    if m:
        return f"{m[1]} crashed"
    m = re.search(r"(?:Killed process|oom-kill).*?\(([^)]+)\)", text)
    if m and "Killed process" in text:
        return f"{m[1]} was killed: out of memory"
    m = re.match(r"(\S+?)\[\d+\]: segfault at", text)
    if m:
        return f"{m[1]} crashed"
    if source == "kernel" and re.search(r"Kernel panic|BUG: unable to handle|^Oops:", text):
        return "the kernel crashed"
    return ""


def parse_journal(text: str) -> list[Record]:
    out, seen = [], set()
    for line in text.splitlines():
        try:
            row = json.loads(line)
            when = int(row["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        message = row.get("MESSAGE")
        if isinstance(message, list):  # journald gives bytes when it is not plain text
            message = bytes(b for b in message if isinstance(b, int)).decode("utf-8", "replace")
        if not isinstance(message, str) or not message.strip():
            continue
        source = str(row.get("SYSLOG_IDENTIFIER") or row.get("_COMM") or "unknown")
        first = message.strip().splitlines()[0][:300]
        if (when, first) not in seen:
            seen.add((when, first))
            out.append(Record(when, source, "", first, _linux_crash(source, first)))
    return sorted(out, key=lambda r: r.time)


def _read_linux(days: float, crashes: bool) -> MachineLog:
    log = MachineLog("Linux")
    base = ["journalctl", "-q", "--no-pager", "-o", "json", "--since", f"-{int(days * 86400)}s"]
    fields = "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM"
    text = run([*base, fields, "-p", "warning", "-n", "200000"], 180)
    text += run([*base, fields, "-k", "-g", "segfault at|Killed process|Kernel panic"], 120)
    log.records = parse_journal(text)
    try:
        listed = run(["journalctl", "--list-boots", "-o", "json"], 60) if crashes else ""
        boots = json.loads(listed or "[]")
    except ValueError:
        boots = []
    for boot in boots[:-1]:  # the last one is still running
        ended = float(boot.get("last_entry") or 0) / 1e6
        if ended < time.time() - days * 86400:
            continue
        tail = run(["journalctl", "-q", "--no-pager", "-o", "cat", "-n", "80", "-b", str(boot.get("boot_id"))], 60)  # fmt: skip
        if tail and not _CLEAN_END.search(tail):
            log.records.append(
                Record(ended + 6, "boot", "", "", "the computer stopped without shutting down")
            )
    log.records.sort(key=lambda r: r.time)
    if not log.records:
        log.problem = "The system journal is empty or not readable. `sudo` may show more."
    return log


def _read_macos(days: float) -> MachineLog:
    log = MachineLog("macOS")
    short = max(
        1, int(min(days, 3) * 1440)
    )  # minutes; the unified log is huge; more would take many minutes
    text = run(
        ["log", "show", "--style", "ndjson", "--last", f"{short}m", "--predicate", "messageType >= 16"],
        600,
    )  # fmt: skip
    for line in text.splitlines():
        try:
            row = json.loads(line)
            stamp = str(row["timestamp"])
            when = time.mktime(time.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S"))
        except (ValueError, KeyError, TypeError):
            continue
        source = os.path.basename(str(row.get("processImagePath") or "unknown"))
        message = str(row.get("eventMessage") or "").strip()
        if message:
            log.records.append(Record(when, source, "", message.splitlines()[0][:300]))
    for folder in ("/Library/Logs/DiagnosticReports", "~/Library/Logs/DiagnosticReports"):
        for path in glob(os.path.expanduser(folder) + "/*.*"):
            name, ext = os.path.splitext(os.path.basename(path))
            when = os.path.getmtime(path)
            if ext not in (".ips", ".crash", ".panic") or when < time.time() - days * 86400:
                continue
            app = re.split(r"[-_]\d{4}-", name)[0]
            kind = "the computer crashed" if ext == ".panic" else f"{app} crashed"
            log.records.append(Record(when, app, "", "", kind))
    log.records.sort(key=lambda r: r.time)
    if not log.records:
        log.problem = "The system log could not be read."
    return log


def read_machine_log(days: float = 90, crashes: bool = True) -> MachineLog:
    """Everything recorded in the last ``days``. ``crashes=False`` skips the slower checks."""
    if platform.system() == "Windows" or in_wsl():
        text = powershell(_WINDOWS.replace("__DAYS__", f"{days:.6f}"), 300)
        log = MachineLog("Windows", parse_windows(text))
        if not log.records:
            log.problem = "Windows did not return any events (PowerShell may be blocked)."
        return log
    return _read_macos(days) if platform.system() == "Darwin" else _read_linux(days, crashes)


def shared_span(records: list[Record]) -> list[Record]:
    """Only the time that every log covers.

    Windows keeps its logs for different lengths of time. Days that one of them does
    not reach would look as if its messages were rare.
    """
    first: dict[str, float] = {}
    for r in records:  # sorted by time
        first.setdefault(r.log, r.time)
    begin = max(first.values(), default=0.0)
    return [r for r in records if r.time >= begin]


def windows_message(provider: str, code: str) -> str:
    """The readable text of a Windows event."""
    if not code.isdigit():
        return ""
    script = _WINDOWS_MESSAGE.replace("__PROVIDER__", provider.replace("'", "''"))
    return powershell(script.replace("__ID__", code), 30).strip()[:200]


def notify(title: str, text: str) -> None:
    """Show a desktop notification, where the system has one."""
    system = "Windows" if in_wsl() else platform.system()
    if system == "Darwin":
        script = f"display notification {json.dumps(text)} with title {json.dumps(title)}"
        run(["osascript", "-e", script], 15)
    elif system == "Windows":
        quote = lambda s: "'" + s.replace("'", "''") + "'"  # noqa: E731
        powershell(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing\n"
            "$n = New-Object System.Windows.Forms.NotifyIcon\n"
            "$n.Icon = [System.Drawing.SystemIcons]::Warning\n$n.Visible = $true\n"
            f"$n.ShowBalloonTip(10000, {quote(title)}, {quote(text)}, 'Warning')\n"
            "Start-Sleep 6\n$n.Dispose()",
            30,
        )
    else:
        run(["notify-send", "--", title, text], 15)
