"""Read what a computer has recorded about its own health.

Battery wear, drive health, memory shortages, overheating, hardware errors and
crashes. Read-only, no administrator rights, nothing leaves the computer. Under
WSL the Windows computer around it is read.
"""

from __future__ import annotations

import datetime as dt
import glob
import json
import os
import platform
import re
import shutil

from loglens.infrastructure.machine_log import STOP_VALUES, how_it_stopped
from loglens.infrastructure.shell import in_wsl, powershell, run

DAYS = 90

WINDOWS_PS = (
    STOP_VALUES
    + r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS
$sys = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
$disks = @(Get-PhysicalDisk | ForEach-Object {
  $w = $null
  $r = $_ | Get-StorageReliabilityCounter
  if ($r) { $w = $r.Wear }
  @{ name = "$($_.FriendlyName)"; type = "$($_.MediaType)"; bus = "$($_.BusType)";
     health = "$($_.HealthStatus)"; wear = $w }
})
$bat = @{}
$f = Join-Path $env:TEMP ('ll-bat-' + [guid]::NewGuid().ToString('N') + '.xml')
powercfg /batteryreport /xml /output $f | Out-Null
if (Test-Path $f) {
  $b = ([xml](Get-Content $f -Raw)).BatteryReport.Batteries.Battery | Select-Object -First 1
  if ($b) { $bat = @{ design = "$($b.DesignCapacity)"; full = "$($b.FullChargeCapacity)"; cycles = "$($b.CycleCount)" } }
  Remove-Item $f -Force
}
$since = (Get-Date).AddDays(-__DAYS__)
function Tally($provider, $ids) {
  $e = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName=$provider; Id=$ids; StartTime=$since })
  $last = ''
  if ($e.Count) { $last = $e[0].TimeCreated.ToString('yyyy-MM-dd') }
  $d = @($e | ForEach-Object { $_.TimeCreated.ToString('yyyy-MM-dd') } | Sort-Object -Unique).Count
  @{ n = $e.Count; days = $d; last = $last }
}
$ev = @{
  unclean = Tally 'Microsoft-Windows-Kernel-Power' @(41)
  bluescreen = Tally 'Microsoft-Windows-WER-SystemErrorReporting' @(1001)
  hw_error = Tally 'Microsoft-Windows-WHEA-Logger' @(1,18,20,46)
  hw_corrected = Tally 'Microsoft-Windows-WHEA-Logger' @(17,19,47)
  low_memory = Tally 'Microsoft-Windows-Resource-Exhaustion-Detector' @(2004)
  throttled = Tally 'Microsoft-Windows-Kernel-Processor-Power' @(37)
  disk_error = Tally 'disk' @(7,11,51,52,153)
  fs_error = Tally @('Ntfs','Microsoft-Windows-Ntfs') @(55)
  gpu_reset = Tally 'Display' @(4101)
}
$stops = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41; StartTime=$since } | ForEach-Object { StopValues $_ })
$diskrows = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='disk'; Id=7,11,51,52,153; StartTime=$since } |
  ForEach-Object { "$($_.TimeCreated.ToString('yyyy-MM-dd'))|$($_.Id)|$($_.Properties[0].Value)" } |
  Group-Object | ForEach-Object { "$($_.Name)|$($_.Count)" })
$drives = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { "$($_.Index)|$($_.InterfaceType)|$($_.Model)" })
$oldest = Get-WinEvent -LogName System -Oldest -MaxEvents 1
$cover = 0
if ($oldest) { $cover = [math]::Round(((Get-Date) - $oldest.TimeCreated).TotalDays, 1) }
@{
  model = "$($cs.Manufacturer) $($cs.Model)"; ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
  cpu = "$($cpu.Name)"; cores = $cpu.NumberOfCores
  os = "$($os.Caption)"; build = [int]$os.BuildNumber
  bios_date = $(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' })
  disk_total_gb = [math]::Round($sys.Size / 1GB); disk_free_gb = [math]::Round($sys.FreeSpace / 1GB)
  disks = $disks; battery = $bat; events = $ev; log_days = $cover
  stops = $stops; disk_rows = $diskrows; drives = $drives
} | ConvertTo-Json -Depth 6 -Compress
"""
)


def num(value):
    m = re.search(r"\d+(?:\.\d+)?", str(value if value is not None else ""))
    return float(m.group()) if m else None


def collect_windows():
    out = powershell(WINDOWS_PS.replace("__DAYS__", str(DAYS)), timeout=240)
    m = re.search(r"\{.*\}", out, re.S)
    if not m:
        return {}
    try:
        d = json.loads(m.group())
    except ValueError:
        return {}
    b = d.get("battery") or {}
    design, full = num(b.get("design")), num(b.get("full"))
    d["battery"] = (
        {"health": round(100 * full / design), "cycles": int(num(b.get("cycles")) or 0)}
        if design and full
        else None
    )
    if isinstance(d.get("disks"), dict):
        d["disks"] = [d["disks"]]
    d["platform"] = "Windows"
    _split_disk_errors(d)
    stops = [how_it_stopped(x) for x in _strings(d.pop("stops", None))]
    d["stops"] = {name: stops.count(name) for name in dict.fromkeys(stops)}
    return d


def _strings(value) -> list[str]:
    return [value] if isinstance(value, str) else [x for x in value or [] if isinstance(x, str)]


def _split_disk_errors(d):
    """Count errors of built-in drives and of all others (USB, WSL, Docker) separately."""
    rows, drives = _strings(d.pop("disk_rows", None)), _strings(d.pop("drives", None))
    if not rows or not drives:
        return
    built_in = set()
    for drive in drives:
        index, bus, model = (drive.split("|", 2) + ["", ""])[:3]
        if bus.upper() != "USB" and not re.search(r"virtual|vhd", model, re.I):
            built_in.add(index)
    groups = {True: [], False: []}
    for row in rows:
        day, code, device, count = (row.split("|") + ["", "", ""])[:4]
        m = re.search(r"Harddisk(\d+)", device)
        index = m[1] if m else ""
        groups[not index or index in built_in].append((day, code, index, int(num(count) or 1)))
    for own, found in groups.items():
        days = sorted({x[0] for x in found})
        d["events"]["disk_error" if own else "other_disk_error"] = {
            "n": sum(x[3] for x in found),
            "days": len(days),
            "last": days[-1] if days else "",
            "codes": sorted({x[1] for x in found}),
            "drives": sorted({x[2] for x in found if x[2]}),
        }


LINUX_PATTERNS = {
    "hw_error": r"\[Hardware Error\]|mce: .*Machine check|Uncorrected error",
    "low_memory": r"Out of memory: Killed process|oom-kill:|systemd-oomd.*Killed",
    "throttled": r"temperature above threshold|critical temperature reached",
    "disk_error": r"I/O error, dev (?!loop|sr|fd)|nvme.*(timeout|controller is down)|ata\d+.*failed command|critical medium error",
    "fs_error": r"EXT4-fs error|BTRFS (error|critical)|XFS .*(corruption|Internal error)",
    "gpu_reset": r"GPU (HANG|reset)|amdgpu.*ring .* timeout|NVRM: Xid",
}


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def collect_linux():
    mem = num(re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo") or "MemTotal: 0").group(1))
    cpu = re.search(r"model name\s*:\s*(.+)", read("/proc/cpuinfo"))
    d = {
        "platform": "Linux",
        "model": (
            read("/sys/class/dmi/id/sys_vendor") + " " + read("/sys/class/dmi/id/product_name")
        ).strip(),
        "ram_gb": round(mem / 1024 / 1024, 1),
        "cpu": cpu.group(1) if cpu else platform.processor(),
        "cores": os.cpu_count(),
        "os": (re.search(r'PRETTY_NAME="?([^"\n]+)', read("/etc/os-release")) or [None, "Linux"])[
            1
        ],
        "disks": [],
        "battery": None,
    }
    m = re.match(r"(\d\d)/(\d\d)/(\d{4})", read("/sys/class/dmi/id/bios_date"))
    d["bios_date"] = f"{m[3]}-{m[1]}-{m[2]}" if m else ""
    for bat in glob.glob("/sys/class/power_supply/BAT*"):
        for kind in ("energy", "charge"):
            full, design = num(read(f"{bat}/{kind}_full")), num(read(f"{bat}/{kind}_full_design"))
            if full and design:
                d["battery"] = {
                    "health": round(100 * full / design),
                    "cycles": int(num(read(f"{bat}/cycle_count")) or 0),
                }
    for blk in sorted(glob.glob("/sys/block/*")):
        name = os.path.basename(blk)
        if re.match(r"loop|ram|zram|dm-|sr|fd|md", name) or read(f"{blk}/removable") == "1":
            continue
        disk = {
            "name": read(f"{blk}/device/model") or name,
            "type": "HDD" if read(f"{blk}/queue/rotational") == "1" else "SSD",
            "health": "Unknown",
            "wear": None,
        }
        if name.startswith("vd") or "virtual" in disk["name"].lower():
            disk["type"] = "Virtual"
        if shutil.which("smartctl"):
            try:
                s = json.loads(run(["smartctl", "-j", "-a", f"/dev/{name}"]) or "{}")
            except ValueError:
                s = {}
            if "smart_status" in s:
                disk["health"] = "Healthy" if s["smart_status"].get("passed") else "Unhealthy"
            disk["wear"] = (s.get("nvme_smart_health_information_log") or {}).get("percentage_used")
        d["disks"].append(disk)
    use = shutil.disk_usage("/")
    d["disk_total_gb"], d["disk_free_gb"] = round(use.total / 1e9), round(use.free / 1e9)
    lines = run(
        [
            "journalctl",
            "_TRANSPORT=kernel",
            "--since",
            f"-{DAYS}d",
            "-o",
            "short-iso",
            "--no-pager",
            "-q",
        ]
    ).splitlines()
    d["events"] = {}
    for key, pat in LINUX_PATTERNS.items():
        hits = [ln[:10] for ln in lines if re.search(pat, ln, re.I)]
        d["events"][key] = {"n": len(set(hits)), "last": hits[-1] if hits else ""}  # days affected
    d["log_days"] = (
        (dt.date.today() - dt.date.fromisoformat(lines[0][:10])).days
        if lines and re.match(r"\d{4}-", lines[0])
        else 0
    )
    return d


def collect_macos():
    kinds = [
        "SPHardwareDataType",
        "SPPowerDataType",
        "SPNVMeDataType",
        "SPSerialATADataType",
        "SPSoftwareDataType",
    ]
    try:
        sp = json.loads(run(["system_profiler", "-json", *kinds], 180) or "{}")
    except ValueError:
        sp = {}
    hw = (sp.get("SPHardwareDataType") or [{}])[0]
    use = shutil.disk_usage("/")
    d = {
        "platform": "macOS",
        "model": hw.get("machine_name", "Mac") + " " + hw.get("machine_model", ""),
        "ram_gb": num(hw.get("physical_memory")) or 0,
        "cpu": hw.get("chip_type") or hw.get("cpu_type", ""),
        "cores": os.cpu_count(),
        "os": (sp.get("SPSoftwareDataType") or [{}])[0].get("os_version", "macOS"),
        "bios_date": "",
        "disk_total_gb": round(use.total / 1e9),
        "disk_free_gb": round(use.free / 1e9),
        "disks": [],
        "battery": None,
        "events": {},
        "log_days": 0,
    }
    for item in sp.get("SPPowerDataType") or []:
        h = item.get("sppower_battery_health_info") or {}
        if h:
            pct = num(h.get("sppower_battery_health_maximum_capacity"))
            d["battery"] = {
                "health": int(pct) if pct else None,
                "cycles": int(h.get("sppower_battery_cycle_count") or 0),
            }
    for kind in ("SPNVMeDataType", "SPSerialATADataType"):
        for ctl in sp.get(kind) or []:
            for it in ctl.get("_items") or []:
                ok = str(it.get("smart_status", "")).lower()
                d["disks"].append(
                    {
                        "name": it.get("_name", ""),
                        "type": "HDD"
                        if "rotational" == str(it.get("spsata_medium_type", "")).lower()
                        else "SSD",
                        "health": "Healthy"
                        if ok == "verified"
                        else "Unhealthy"
                        if "fail" in ok
                        else "Unknown",
                        "wear": None,
                    }
                )
    cutoff = dt.datetime.now().timestamp() - DAYS * 86400

    def files(pattern):
        fs = [
            f
            for base in (
                "/Library/Logs/DiagnosticReports",
                "/Library/Logs/DiagnosticReports/Retired",
            )
            for f in glob.glob(f"{base}/{pattern}")
        ]
        ts = sorted({os.path.getmtime(f) for f in fs if os.path.getmtime(f) > cutoff})
        return {"n": len(ts), "last": dt.date.fromtimestamp(ts[-1]).isoformat() if ts else ""}

    d["events"] = {"bluescreen": files("*.panic"), "low_memory": files("JetsamEvent*")}
    return d


def collect() -> dict:
    """Facts about this computer, or an empty dict when they cannot be read."""
    if platform.system() == "Windows" or in_wsl():
        return collect_windows()
    return collect_macos() if platform.system() == "Darwin" else collect_linux()
