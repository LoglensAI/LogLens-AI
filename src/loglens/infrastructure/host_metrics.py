"""How busy is this computer: processor, memory, swap, disks, load. On Linux, macOS and Windows,
without another package. In a container these are the numbers of the machine around it."""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import subprocess
import time
from typing import Any

from loglens.infrastructure.metrics_store import Labels, Sample

_SKIP = re.compile(r"^/(?:proc|sys|dev|run|snap|boot/efi|var/lib/(?:docker|kubelet|containerd)|etc/)")  # fmt: skip
_REAL = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "overlay", "apfs", "hfs", "nfs", "nfs4", "cifs", "fuseblk", "9p", "vfat", "virtiofs"}  # fmt: skip
SLOW = 60.0  # seconds between two looks where a program must be started for it


class Host:
    def __init__(self) -> None:
        self._name = platform.node() or "localhost"
        self._busy: tuple[float, float] | None = None
        self._kept: tuple[float, dict[str, float]] = (0.0, {})

    def samples(self) -> list[Sample]:
        now, out = time.time(), []
        base = {"job": "machine", "instance": self._name}

        def add(name: str, value: float | None, **more: str) -> None:
            if value is not None and value == value:
                out.append((name, {**base, **more}, now, round(float(value), 6)))

        add("machine_cpu_ratio", self._cpu())
        for name, value in self._memory().items():
            add(name, value)
        cores = os.cpu_count() or 1
        if hasattr(os, "getloadavg"):
            try:
                add("machine_load_per_core", os.getloadavg()[1] / cores)
            except OSError:
                pass
        for path in _disks():
            try:
                total, _used, free = shutil.disk_usage(path)
            except OSError:
                continue
            if total:
                add("machine_disk_ratio", 1 - free / total, path=path)
                add("machine_disk_free_bytes", free, path=path)
        return out

    def _cpu(self) -> float | None:
        now = _busy_and_all()
        if now is None:
            return None
        before, self._busy = self._busy, now
        if before is None or now[1] <= before[1]:
            return None
        return min(1.0, max(0.0, (now[0] - before[0]) / (now[1] - before[1])))

    def _memory(self) -> dict[str, float]:
        system = platform.system()
        if system == "Linux":
            return _linux_memory()
        if system == "Windows":
            return _windows_memory()
        if system == "Darwin":
            when, known = self._kept
            if time.monotonic() - when > SLOW:
                self._kept = (time.monotonic(), known := _mac_memory())
            return known
        return {}


def _busy_and_all() -> tuple[float, float] | None:
    """(time that the processors worked, time that passed on them), from the start on."""
    system = platform.system()
    try:
        if system == "Linux":
            with open("/proc/stat", encoding="ascii") as fh:
                t = [float(x) for x in fh.readline().split()[1:9]]
            return sum(t) - t[3] - t[4], sum(t)
        if system == "Windows":
            return _windows_cpu()
        if system == "Darwin":
            return _mac_cpu()
    except (OSError, ValueError, IndexError, AttributeError):
        pass
    return None


def _windows_cpu() -> tuple[float, float]:
    parts = [ctypes.c_ulonglong() for _ in range(3)]
    ctypes.windll.kernel32.GetSystemTimes(*[ctypes.byref(p) for p in parts])  # type: ignore[attr-defined]
    idle, kernel, user = (p.value for p in parts)  # the time of the kernel contains the idle time
    return float(kernel + user - idle), float(kernel + user)


def _mac_cpu() -> tuple[float, float] | None:
    lib = ctypes.CDLL("/usr/lib/libSystem.dylib")
    ticks, count = (ctypes.c_uint * 4)(), ctypes.c_uint(4)
    if lib.host_statistics(lib.mach_host_self(), 3, ticks, ctypes.byref(count)) != 0:
        return None
    user, system, idle, nice = ticks
    return float(user + system + nice), float(user + system + idle + nice)


def _linux_memory() -> dict[str, float]:
    kb: dict[str, float] = {}
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                name, _, value = line.partition(":")
                kb[name] = float(value.split()[0])
    except (OSError, ValueError, IndexError):
        return {}
    out = {}
    if kb.get("MemTotal"):
        out["machine_memory_ratio"] = 1 - kb.get("MemAvailable", kb.get("MemFree", 0)) / kb["MemTotal"]  # fmt: skip
        out["machine_memory_bytes"] = kb["MemTotal"] * 1024
    if kb.get("SwapTotal"):
        out["machine_swap_ratio"] = 1 - kb.get("SwapFree", 0) / kb["SwapTotal"]
    return out


def _windows_memory() -> dict[str, float]:
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (n, ctypes.c_ulonglong) for n in ("total", "free", "page", "page_free", "virtual", "virtual_free", "extended")
        ]  # fmt: skip

    status: Any = Status()
    status.length = ctypes.sizeof(Status)
    try:
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
            return {}
    except (OSError, AttributeError):
        return {}
    return {"machine_memory_ratio": 1 - status.free / max(1, status.total), "machine_memory_bytes": float(status.total)}  # fmt: skip


def _mac_memory() -> dict[str, float]:
    try:
        total = float(subprocess.run(["/usr/sbin/sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5).stdout)  # fmt: skip
        said = subprocess.run(["/usr/bin/vm_stat"], capture_output=True, text=True, timeout=5).stdout  # fmt: skip
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    page = re.search(r"page size of (\d+)", said)
    size = int(page[1]) if page else 4096
    pages = {m[1]: int(m[2]) for m in re.finditer(r"^Pages ([\w -]+):\s+(\d+)", said, re.MULTILINE)}  # fmt: skip
    used = sum(pages.get(k, 0) for k in ("active", "wired down", "occupied by compressor")) * size
    return {"machine_memory_ratio": min(1.0, used / total), "machine_memory_bytes": total} if total and used else {}  # fmt: skip


def _disks() -> list[str]:
    system = platform.system()
    if system == "Windows":
        return [f"{c}:\\" for c in "CDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{c}:\\")][:8]
    if system != "Linux":
        return ["/"]
    found, seen = [], set()
    try:
        with open("/proc/mounts", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                device, path, kind = line.split()[:3]
                path = path.replace("\\040", " ")
                if kind in _REAL and not _SKIP.match(path) and device not in seen and os.path.isdir(path):  # fmt: skip
                    seen.add(device)
                    found.append(path)
    except (OSError, ValueError):
        pass
    return found[:20] or ["/"]


__all__ = ["Host", "Labels"]
