"""Read Windows process telemetry through Win32 without launching PowerShell."""
import ctypes as ct
from ctypes import wintypes as wt

MAX_PROCESSES = 4096
TH32CS_SNAPPROCESS = 2
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

kernel = ct.WinDLL("kernel32", use_last_error=True)
psapi = ct.WinDLL("psapi", use_last_error=True)


class ProcessEntry(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("usage", wt.DWORD), ("pid", wt.DWORD),
        ("heap", ct.c_size_t), ("module", wt.DWORD), ("threads", wt.DWORD),
        ("parent", wt.DWORD), ("priority", wt.LONG), ("flags", wt.DWORD),
        ("image", wt.WCHAR * 260),
    ]


class MemoryCounters(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("faults", wt.DWORD),
        ("peak_working_set", ct.c_size_t), ("working_set", ct.c_size_t),
        ("peak_paged_pool", ct.c_size_t), ("paged_pool", ct.c_size_t),
        ("peak_nonpaged_pool", ct.c_size_t), ("nonpaged_pool", ct.c_size_t),
        ("pagefile_usage", ct.c_size_t), ("peak_pagefile_usage", ct.c_size_t),
    ]


def bind(library, name, restype, *argtypes):
    function = getattr(library, name)
    function.restype = restype
    function.argtypes = argtypes
    return function


snapshot_handle = bind(kernel, "CreateToolhelp32Snapshot", wt.HANDLE, wt.DWORD, wt.DWORD)
first = bind(kernel, "Process32FirstW", wt.BOOL, wt.HANDLE, ct.POINTER(ProcessEntry))
next_process = bind(kernel, "Process32NextW", wt.BOOL, wt.HANDLE, ct.POINTER(ProcessEntry))
open_process = bind(kernel, "OpenProcess", wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
close = bind(kernel, "CloseHandle", wt.BOOL, wt.HANDLE)
times = bind(kernel, "GetProcessTimes", wt.BOOL, wt.HANDLE, *([ct.POINTER(wt.FILETIME)] * 4))
memory_info = bind(psapi, "GetProcessMemoryInfo", wt.BOOL, wt.HANDLE,
                   ct.POINTER(MemoryCounters), wt.DWORD)
image_name = bind(kernel, "QueryFullProcessImageNameW", wt.BOOL, wt.HANDLE,
                  wt.DWORD, wt.LPWSTR, ct.POINTER(wt.DWORD))


def ticks(filetime):
    return (filetime.dwHighDateTime << 32) | filetime.dwLowDateTime


def process_image(pid, expected_start):
    handle = open_process(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        created, exited, kernel_time, user_time = (wt.FILETIME() for _ in range(4))
        if (not times(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel_time), ct.byref(user_time))
                or str(ticks(created)) != expected_start or ticks(exited)):
            return None
        path = ct.create_unicode_buffer(32768)
        size = wt.DWORD(len(path))
        if image_name(handle, 0, path, ct.byref(size)):
            return path.value
        return None
    finally:
        close(handle)


def read_process(pid, name):
    result = dict(pid=pid, name=name, started=None, cpu_seconds=None, memory_bytes=None)
    handle = open_process(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return result
    try:
        created, exited, kernel_time, user_time = (wt.FILETIME() for _ in range(4))
        if times(handle, ct.byref(created), ct.byref(exited), ct.byref(kernel_time), ct.byref(user_time)):
            result["started"] = str(ticks(created))
            result["cpu_seconds"] = (ticks(kernel_time) + ticks(user_time)) / 10_000_000
        counters = MemoryCounters(size=ct.sizeof(MemoryCounters))
        if memory_info(handle, ct.byref(counters), counters.size):
            result["memory_bytes"] = counters.working_set
        return result
    finally:
        close(handle)


def collect():
    handle = snapshot_handle(TH32CS_SNAPPROCESS, 0)
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        entry = ProcessEntry(size=ct.sizeof(ProcessEntry))
        if not first(handle, ct.byref(entry)):
            raise ct.WinError(ct.get_last_error())
        processes = []
        while True:
            processes.append(read_process(entry.pid, entry.image.removesuffix(".exe")))
            if len(processes) >= MAX_PROCESSES:
                return processes
            if not next_process(handle, ct.byref(entry)):
                error = ct.get_last_error()
                if error != 18:  # ERROR_NO_MORE_FILES
                    raise ct.WinError(error)
                return processes
    finally:
        close(handle)

