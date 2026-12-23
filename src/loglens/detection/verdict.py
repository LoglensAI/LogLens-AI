"""Keep, fix or replace a computer? Decide from what it recorded about itself.

Every finding needs evidence. Without evidence there is no finding.
"""

from __future__ import annotations

DAYS = 90


def _disk_words(event):
    """Event 153 is a request that was slow and tried again; the others are failures."""
    codes = (event or {}).get("codes")
    if codes == ["153"]:
        return "slow requests that were tried again (event 153)"
    return "disk errors" + (f" (event {', '.join(codes)})" if codes else "")


_HOW = {
    "bluescreen": "with a blue screen",
    "button": "by holding the power button",
    "sleep": "while asleep",
    "power": "by losing power or freezing",
}


def _stopping(stops, crashes, span, gpu_resets):
    """The finding for a computer that keeps going down, by how it usually happens."""
    parts = sorted(((n, how) for how, n in stops.items()), reverse=True)
    evidence = f"{crashes} times {span}"
    if parts:
        evidence += ": " + ", ".join(f"{n} {_HOW[how]}" for n, how in parts)
    usual = parts[0][1] if parts and 2 * parts[0][0] >= crashes else ""
    if usual == "button":
        what = "It is often switched off with the power button"
        do = (
            "If you do that because it freezes or won't wake up, update the graphics driver and "
            "the BIOS. If it is a habit, use Shut down: a hard power-off can damage files."
        )
    elif usual == "sleep":
        what = "It often goes down while asleep"
        do = (
            "First check the simple reason: the battery may run empty during sleep. Use Hibernate or "
            "Shut down overnight for a few days. If it still happens, or it was plugged in, update "
            "the BIOS and the graphics driver."
        )
    elif usual == "power":
        what = "It often stops without Windows noticing why"
        do = (
            "Either the power went away or it froze. First rule out the simple ones: switched off "
            "at the wall, an empty battery, overheating, a loose charger."
        )
    else:
        what = "It stops unexpectedly"
        do = "Crashes this often are usually a driver or an update. Check what changed before the first one."
    if gpu_resets >= 2:
        do = f"The graphics driver also reset {gpu_resets} times: reinstall it first. " + do
    return what, evidence, do


def judge(f):
    """facts -> (verdict, headline, findings, unknown). Findings: (weight, title, evidence, action)."""
    ev = f.get("events") or {}
    n = lambda k: int((ev.get(k) or {}).get("n") or 0)  # noqa: E731
    last = lambda k: (ev.get(k) or {}).get("last") or "?"  # noqa: E731
    # Some faults are logged once per CPU core or per retry, so count days.
    on = lambda k: int((ev.get(k) or {}).get("days") or n(k))  # noqa: E731
    urgent, parts, care, terminal, unknown, good = [], [], [], [], [], []
    days = min(DAYS, int(f.get("log_days") or 0))
    span = f"in the last {days} days" if days >= 2 else "in the available logs"
    of = f"of the last {days} days" if days >= 2 else "days"

    real = [d for d in f.get("disks") or [] if d.get("type") != "Virtual"]
    bad = [
        d
        for d in real
        if str(d.get("health", "")).lower() in ("unhealthy", "warning")
        or (d.get("wear") or 0) >= 90
    ]
    if bad:
        d = bad[0]
        why = f"{d['name']} reports itself as {d['health']}" + (
            f", {d['wear']}% worn" if d.get("wear") else ""
        )
        urgent.append(
            (
                "The drive is failing",
                why,
                "Back up today, then replace the drive. The rest of the computer is not the problem.",
            )
        )
    elif on("disk_error") >= 3 or on("fs_error") >= 2:
        urgent.append(
            (
                "The drive has trouble reading or writing",
                f"{_disk_words(ev.get('disk_error'))} on {on('disk_error')} {of}, file system errors on {on('fs_error')}, last on {last('disk_error') if n('disk_error') else last('fs_error')}",
                "Back up now. Unplug external drives and check again; if errors continue, replace the drive.",
            )
        )
    elif real:
        good.append(
            "Drive: no failure reported"
            + (f", no errors {span}" if days >= 7 and not n("disk_error") else "")
        )
    if not real:
        unknown.append("drive health")
    if on("other_disk_error") >= 3:
        other = ev["other_disk_error"]
        numbers = ", ".join(other.get("drives") or []) or "?"
        care.append(
            (
                "A drive that is not built in logs errors",
                f"{_disk_words(other)} on {on('other_disk_error')} {of}, disk number {numbers}",
                "Usually the virtual disk of WSL or Docker, or a USB drive. Not a reason to replace "
                "this computer. If you use a USB drive, keep a second copy of what is on it.",
            )
        )
    if any(d.get("type") == "HDD" for d in real) and not any(d.get("type") == "SSD" for d in real):
        parts.append(
            (
                "It runs on a mechanical hard drive",
                f"{real[0]['name']} is a hard disk",
                "An SSD is the one upgrade that makes a computer like this feel new.",
            )
        )

    b = f.get("battery")
    if b and b.get("health"):
        if b["health"] < 60:
            parts.append(
                (
                    "The battery is worn out",
                    f"holds {b['health']}% of its original charge"
                    + (f" after {b['cycles']} cycles" if b.get("cycles") else ""),
                    "Replace the battery, not the laptop.",
                )
            )
        elif b["health"] < 80:
            care.append(
                (
                    "The battery is ageing",
                    f"holds {b['health']}% of its original charge",
                    "Fine for now. Plan a battery, not a laptop, when it bothers you.",
                )
            )
        else:
            good.append(f"Battery: {b['health']}% of original capacity")

    ram = float(f.get("ram_gb") or 0)
    if n("low_memory") >= 3 or (ram and ram < 7 and n("low_memory")):
        parts.append(
            (
                "It keeps running out of memory",
                f"{n('low_memory')} memory shortages {span}, {ram:g} GB installed",
                "Add memory if this model allows it (search the model name + 'RAM upgrade'). If it is soldered, close or remove the heaviest app first.",
            )
        )
    elif ram and ram < 7:
        care.append(
            (
                "Memory is tight",
                f"{ram:g} GB installed",
                "Enough for light use. No shortage was logged.",
            )
        )
    elif ram:
        good.append(
            f"Memory: {ram:g} GB, {'no shortages' if not n('low_memory') else str(n('low_memory')) + ' shortage(s)'} {span}"
        )

    if on("throttled") >= 3:
        care.append(
            (
                "It slows itself down to stay cool",
                f"on {on('throttled')} different days {span}, last on {last('throttled')}",
                "Clean the fans and vents and check it is on its own charger. This often feels like 'an old, slow laptop'.",
            )
        )
    if on("hw_error") >= 3:
        terminal.append(
            (
                "The processor or main board reports uncorrected errors",
                f"on {on('hw_error')} different days {span}, last on {last('hw_error')}",
                "Undo any overclock and update the BIOS. If errors continue, this is the expensive kind of fault: get a repair quote before spending on parts.",
            )
        )
    elif n("hw_error"):
        care.append(
            (
                "A hardware error was logged",
                f"{n('hw_error')} {span}",
                "One can be a fluke. Check again in a month.",
            )
        )
    crashes = max(n("unclean"), n("bluescreen"))
    if crashes >= 3:
        care.append(_stopping(f.get("stops") or {}, crashes, span, n("gpu_reset")))
    elif days >= 7:
        good.append(f"Stability: {crashes} unexpected stops {span}")
    tot, free = f.get("disk_total_gb") or 0, f.get("disk_free_gb") or 0
    if tot and free / tot < 0.08:
        care.append(
            (
                "The drive is almost full",
                f"{free} of {tot} GB free",
                "Free some space. A full drive makes any computer slow, new ones too.",
            )
        )
    if (
        f.get("platform") == "Windows"
        and 0 < int(f.get("build") or 0) < 22000
        and "server" not in str(f.get("os", "")).lower()
    ):
        care.append(
            (
                "Windows 10 is out of regular support",
                str(f.get("os")),
                "That is a software reason, not a hardware one. Check for Windows 11, or put Linux on it, before buying.",
            )
        )
    if days < 7:
        unknown.append(f"history (only {days} days of logs found)")

    if terminal and (urgent or len(parts) >= 2):
        v, head = (
            "REPLACE",
            "Several expensive faults at once. Repairing this one is hard to justify.",
        )
    elif terminal:
        v, head = (
            "GET A QUOTE",
            "One serious fault. Don't buy parts or a new computer until someone confirms it.",
        )
    elif bad:
        v, head = "FIX ONE PART", "Back up first. You need a drive, not a new computer."
    elif urgent:
        v, head = (
            "BACK UP, THEN CHECK THE DRIVE",
            "The drive is the suspect. The rest of the computer looks worth keeping.",
        )
    elif len(parts) >= 3:
        v, head = (
            "COMPARE COSTS",
            f"{len(parts)} parts need attention. Add up their price before you decide.",
        )
    elif parts:
        v, head = (
            "FIX, DON'T REPLACE",
            "You need "
            + ("one part" if len(parts) == 1 else "two parts")
            + ", not a new computer.",
        )
    elif days < 7:
        v, head = "NOT ENOUGH DATA", "Too little was recorded here to judge honestly."
    else:
        v, head = "KEEP IT", "Nothing recorded here justifies buying a new computer."
    return v, head, urgent + terminal + parts + care, good, unknown


# Made-up computers for `loglens verdict --demo`.
DEMOS = {
    "'It's so slow, I need a new laptop'": {
        "platform": "Windows",
        "model": "HP Pavilion 15",
        "ram_gb": 7.8,
        "os": "Windows 11 Home",
        "build": 26100,
        "bios_date": "2020-08-01",
        "disk_total_gb": 475,
        "disk_free_gb": 210,
        "disks": [{"name": "WDC PC SN530", "type": "SSD", "health": "Healthy"}],
        "battery": {"health": 52, "cycles": 911},
        "log_days": 90,
        "events": {
            "throttled": {"n": 328, "days": 41, "last": "2026-12-20"},
            "low_memory": {"n": 1, "last": "2026-11-02"},
        },
    },
    "'It works fine'": {
        "platform": "Windows",
        "model": "Dell Inspiron 5570",
        "ram_gb": 15.9,
        "os": "Windows 11 Pro",
        "build": 26100,
        "bios_date": "2021-03-01",
        "disk_total_gb": 930,
        "disk_free_gb": 400,
        "disks": [{"name": "TOSHIBA MQ04", "type": "HDD", "health": "Healthy"}],
        "battery": {"health": 83},
        "log_days": 90,
        "events": {
            "disk_error": {"n": 212, "days": 37, "last": "2026-12-21"},
            "fs_error": {"n": 4, "last": "2026-12-19"},
        },
    },
    "'IT says it is 4 years old, so it is due'": {
        "platform": "Windows",
        "model": "LENOVO ThinkPad T14",
        "ram_gb": 15.7,
        "os": "Windows 11 Enterprise",
        "build": 26100,
        "bios_date": "2022-05-10",
        "disk_total_gb": 476,
        "disk_free_gb": 180,
        "disks": [{"name": "SAMSUNG MZVLB512", "type": "SSD", "health": "Healthy"}],
        "battery": {"health": 84, "cycles": 390},
        "log_days": 90,
        "events": {},
    },
}
