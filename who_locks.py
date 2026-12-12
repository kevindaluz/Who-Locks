#!/usr/bin/env python3
"""Show which processes stop a file or folder from being deleted.

GUI: run with no arguments, double-click Who-Locks.bat, or run Who-Locks.exe
(the packaged build, which needs no Python). Pick a folder or file, read the
list, and optionally end a listed process. Dropping a folder onto the .bat or
.exe opens the window and checks it straight away.

CLI usage:
    python who_locks.py <file-or-folder> [more paths ...]
    python who_locks.py --gui [path]

Windows refuses to delete a folder for three common reasons, and this checks
all three:

  1. A process has the folder (or a subfolder) as its working directory,
     e.g. a terminal or a Claude Code session started there.
  2. A process has a file inside it open (found with the Windows Restart
     Manager, the same service installers use for "files in use").
  3. A program is running from inside it.

Not detected: a process holding a handle on a directory itself without
sitting in it (rare; some file watchers do this). Processes owned by other
users or by the system can only be inspected when run as administrator; the
report says how many were skipped.

The CLI only reports. The GUI can end a process, but only the one you select
and only after you confirm (taskkill /PID <pid> /T /F).

Requires: 64-bit Python 3 on Windows. No third-party packages; the GUI uses
tkinter (bundled with Python).

Build the standalone .exe yourself (needs pip install pyinstaller):
    python -m PyInstaller --onefile --windowed --name Who-Locks who_locks.py
The result lands in dist/. Released builds are made the same way by
.github/workflows/build.yml.

CLI exit codes: 0 = nothing found, 1 = lockers found.
"""

import ctypes
import os
import sys
from ctypes import wintypes

if os.name != "nt":
    sys.exit("who_locks.py only runs on Windows.")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
rstrtmgr = ctypes.WinDLL("rstrtmgr")

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
TH32CS_SNAPPROCESS = 0x2
INVALID_HANDLE = ctypes.c_void_p(-1).value
ERROR_MORE_DATA = 234

RM_BATCH = 2000          # files per Restart Manager session
MAX_FILES_SHOWN = 5      # example files listed per process


# ---------------------------------------------------------------- processes

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
]
ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]


def list_processes():
    """Return {pid: exe name} for every running process."""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE:
        return {}
    procs = {}
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
    while ok:
        procs[entry.th32ProcessID] = entry.szExeFile
        ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    kernel32.CloseHandle(snap)
    return procs


def _read(handle, address, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t()
    if not kernel32.ReadProcessMemory(handle, address, buf, size, ctypes.byref(got)):
        return None
    return buf.raw[: got.value]


def _read_ptr(handle, address, width):
    data = _read(handle, address, width)
    if not data or len(data) < width:
        return None
    return int.from_bytes(data, "little")


def process_cwd(handle):
    """Read a process's working directory out of its PEB. None on failure."""
    # A 32-bit process keeps its live working directory in its 32-bit PEB.
    peb32 = ctypes.c_size_t()
    ntdll.NtQueryInformationProcess(handle, 26, ctypes.byref(peb32),
                                    ctypes.sizeof(peb32), None)
    if peb32.value:
        peb, width, params_off, len_off, buf_off = peb32.value, 4, 0x10, 0x24, 0x28
    else:
        info = (ctypes.c_size_t * 6)()   # PROCESS_BASIC_INFORMATION
        if ntdll.NtQueryInformationProcess(handle, 0, info, ctypes.sizeof(info), None):
            return None
        peb, width, params_off, len_off, buf_off = info[1], 8, 0x20, 0x38, 0x40
    if not peb:
        return None
    params = _read_ptr(handle, peb + params_off, width)
    if not params:
        return None
    length = _read_ptr(handle, params + len_off, 2)
    buffer = _read_ptr(handle, params + buf_off, width)
    if not length or not buffer:
        return None
    raw = _read(handle, buffer, length)
    return raw.decode("utf-16-le", "replace") if raw else None


def process_exe(pid):
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(handle)


# ---------------------------------------------------------- Restart Manager

class RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD),
                ("ProcessStartTime", wintypes.FILETIME)]


class RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", RM_UNIQUE_PROCESS),
        ("strAppName", wintypes.WCHAR * 256),
        ("strServiceShortName", wintypes.WCHAR * 64),
        ("ApplicationType", ctypes.c_int),
        ("AppStatus", wintypes.ULONG),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


def rm_lockers(files):
    """Return {pid: app name} of processes holding any of these files open."""
    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(33)
    if rstrtmgr.RmStartSession(ctypes.byref(session), 0, key):
        return {}
    try:
        array = (wintypes.LPCWSTR * len(files))(*files)
        if rstrtmgr.RmRegisterResources(session, len(files), array, 0, None, 0, None):
            return {}
        needed = wintypes.UINT()
        count = wintypes.UINT(0)
        reasons = wintypes.DWORD()
        result = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                                    None, ctypes.byref(reasons))
        if result != ERROR_MORE_DATA or not needed.value:
            return {}
        infos = (RM_PROCESS_INFO * needed.value)()
        count = wintypes.UINT(needed.value)
        if rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                              infos, ctypes.byref(reasons)):
            return {}
        return {infos[i].Process.dwProcessId: infos[i].strAppName
                for i in range(count.value)}
    finally:
        rstrtmgr.RmEndSession(session)


def pin_files(files, found):
    """Narrow a batch with lockers down to the files each process holds.

    found maps pid -> {"app": name, "files": [paths]}.
    """
    lockers = rm_lockers(files)
    if not lockers:
        return
    for pid, app in lockers.items():
        found.setdefault(pid, {"app": app, "files": []})
    if len(files) == 1:
        for pid in lockers:
            found[pid]["files"].append(files[0])
        return
    # Stop splitting once every locker in this batch has enough examples.
    if all(len(found[pid]["files"]) >= MAX_FILES_SHOWN for pid in lockers):
        return
    mid = len(files) // 2
    pin_files(files[:mid], found)
    pin_files(files[mid:], found)


# --------------------------------------------------------------------- scan

def norm(path):
    return os.path.normcase(os.path.abspath(path)).rstrip("\\")


def inside(path, root):
    path = norm(path)
    return path == root or path.startswith(root + "\\")


def scan_processes(root, is_dir):
    """Fast pass: working directories and running programs.

    Returns ({pid: [reason, ...]}, {pid: name}, pids skipped).
    """
    procs = list_processes()
    reasons = {}
    skipped = 0
    me = os.getpid()
    for pid in procs:
        if pid in (0, 4, me):
            continue
        exe = process_exe(pid)
        if exe and inside(exe, root):
            reasons.setdefault(pid, []).append("running from: " + exe)
        if not is_dir:
            continue
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                      False, pid)
        if not handle:
            skipped += 1
            continue
        try:
            cwd = process_cwd(handle)
        finally:
            kernel32.CloseHandle(handle)
        if cwd and inside(cwd, root):
            reasons.setdefault(pid, []).append("working directory: " + cwd.rstrip("\\"))
    return reasons, procs, skipped


def scan_files(files, progress=None, stop=None):
    """Slow pass: open files. Returns {pid: {"app": name, "files": [paths]}}.

    progress(done, total) is called after each batch; stop is an optional
    threading.Event that ends the pass early.
    """
    found = {}
    for start in range(0, len(files), RM_BATCH):
        if stop is not None and stop.is_set():
            break
        pin_files(files[start:start + RM_BATCH], found)
        if progress:
            progress(min(start + RM_BATCH, len(files)), len(files))
    found.pop(os.getpid(), None)
    return found


def list_files(target, stop=None):
    """Every file under a folder (or the file itself)."""
    if not os.path.isdir(target):
        return [target]
    files = []
    for folder, _, names in os.walk(target):
        if stop is not None and stop.is_set():
            break
        files.extend(os.path.join(folder, name) for name in names)
    return files


def file_reasons(found, procs):
    """Turn scan_files output into {pid: [reason, ...]}, naming new pids."""
    reasons = {}
    for pid, hit in found.items():
        procs.setdefault(pid, hit["app"])
        shown = hit["files"][:MAX_FILES_SHOWN]
        reasons[pid] = (["open file: " + path for path in shown]
                        or ["open file (could not pin down which)"])
    return reasons


# ---------------------------------------------------------------------- CLI

def print_hits(reasons, procs):
    for pid in sorted(reasons):
        print(f"\n  PID {pid}  {procs.get(pid, '?')}")
        for line in reasons[pid]:
            print(f"      {line}")


def report(target):
    if not os.path.exists(target):
        print(f"Not found: {target}")
        return False
    target = os.path.abspath(target)
    is_dir = os.path.isdir(target)
    print(f"\n{target}")

    # The fast pass answers most "can't delete this folder" cases in a second,
    # so its results print before the file scan starts.
    reasons, procs, skipped = scan_processes(norm(target), is_dir)
    print_hits(reasons, procs)

    files = list_files(target)
    if is_dir:
        print(f"\n  Checking {len(files):,} files for open handles "
              "(large folders take a minute or two; Ctrl+C to stop) ...")
    show = sys.stdout.isatty() and len(files) > RM_BATCH

    def progress(done, total):
        if show:
            print(f"\r  checked {done:,} of {total:,} files", end="", flush=True)

    try:
        found = scan_files(files, progress)
    except KeyboardInterrupt:
        found = {}
        print("\n  File check stopped early.")
    if show:
        print("\r" + " " * 50 + "\r", end="")

    from_files = file_reasons(found, procs)
    print_hits(from_files, procs)

    any_found = bool(reasons or from_files)
    if any_found:
        print("\n  Close those programs, or end one with:  taskkill /PID <pid> /T /F")
    else:
        print("  Nothing found holding it.")
    if skipped:
        print(f"\n  {skipped} processes could not be inspected (system or another "
              "user's).\n  Run from an administrator prompt to include them.")
    return any_found


# ---------------------------------------------------------------------- GUI

def run_gui(initial=None):
    import queue
    import subprocess
    import threading
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)   # crisp text on HiDPI
    except (AttributeError, OSError):
        pass

    root = tk.Tk()
    root.title("Who Locks - what is stopping this from being deleted?")
    root.geometry("900x480")
    root.minsize(640, 320)

    path_var = tk.StringVar(value=initial or "")
    status_var = tk.StringVar(value="Choose a folder or file, then click Check.")
    events = queue.Queue()
    state = {"stop": None, "running": False, "hits": 0}

    top = ttk.Frame(root, padding=(10, 10, 10, 4))
    top.pack(fill="x")
    ttk.Label(top, text="Folder or file:").pack(side="left")
    entry = ttk.Entry(top, textvariable=path_var)
    entry.pack(side="left", fill="x", expand=True, padx=6)

    def pick_folder():
        chosen = filedialog.askdirectory(title="Folder you want to delete")
        if chosen:
            path_var.set(os.path.normpath(chosen))
            start()

    def pick_file():
        chosen = filedialog.askopenfilename(title="File you want to delete")
        if chosen:
            path_var.set(os.path.normpath(chosen))
            start()

    ttk.Button(top, text="Folder...", command=pick_folder).pack(side="left")
    ttk.Button(top, text="File...", command=pick_file).pack(side="left", padx=(4, 0))

    bar = ttk.Frame(root, padding=(10, 0, 10, 6))
    bar.pack(fill="x")
    check_btn = ttk.Button(bar, text="Check")
    check_btn.pack(side="left")
    stop_btn = ttk.Button(bar, text="Stop", state="disabled")
    stop_btn.pack(side="left", padx=4)
    end_btn = ttk.Button(bar, text="End selected process", state="disabled")
    end_btn.pack(side="right")
    meter = ttk.Progressbar(bar, mode="determinate")
    meter.pack(side="left", fill="x", expand=True, padx=8)

    body = ttk.Frame(root, padding=(10, 0, 10, 0))
    body.pack(fill="both", expand=True)
    columns = ("pid", "process", "reason", "path")
    tree = ttk.Treeview(body, columns=columns, show="headings", selectmode="browse")
    for name, title, width, stretch in (
            ("pid", "PID", 70, False), ("process", "Process", 150, False),
            ("reason", "Why", 130, False), ("path", "Where", 500, True)):
        tree.heading(name, text=title)
        tree.column(name, width=width, stretch=stretch, anchor="w")
    scroll = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    tree.pack(side="left", fill="both", expand=True)

    ttk.Label(root, textvariable=status_var, padding=(10, 6), wraplength=860,
              justify="left").pack(fill="x")

    def add_hits(reasons, procs):
        for pid in sorted(reasons):
            for line in reasons[pid]:
                reason, _, where = line.partition(": ")
                tree.insert("", "end", values=(pid, procs.get(pid, "?"), reason, where))
                state["hits"] += 1

    def worker(target, stop):
        try:
            is_dir = os.path.isdir(target)
            events.put(("status", "Checking running processes ..."))
            reasons, procs, skipped = scan_processes(norm(target), is_dir)
            events.put(("hits", reasons, procs))
            events.put(("status", "Listing files ..."))
            files = list_files(target, stop)
            events.put(("status", f"Checking {len(files):,} files for open handles ..."))
            found = scan_files(files, lambda d, t: events.put(("progress", d, t)), stop)
            events.put(("hits", file_reasons(found, procs), procs))
            events.put(("done", skipped, stop.is_set()))
        except Exception as error:   # show it rather than die silently in a thread
            events.put(("error", f"{type(error).__name__}: {error}"))

    def start(*_):
        if state["running"]:
            return
        target = path_var.get().strip().strip('"')
        if not target:
            status_var.set("Choose a folder or file first.")
            return
        if not os.path.exists(target):
            status_var.set(f"Not found: {target}")
            return
        target = os.path.abspath(target)
        path_var.set(target)
        tree.delete(*tree.get_children())
        meter.configure(value=0, maximum=1)
        state.update(running=True, hits=0, stop=threading.Event())
        check_btn.configure(state="disabled")
        stop_btn.configure(state="normal")
        end_btn.configure(state="disabled")
        threading.Thread(target=worker, args=(target, state["stop"]), daemon=True).start()

    def stop():
        if state["stop"] is not None:
            state["stop"].set()
            status_var.set("Stopping after the current batch of files ...")

    def finish(text):
        state["running"] = False
        check_btn.configure(state="normal")
        stop_btn.configure(state="disabled")
        status_var.set(text)

    def pump():
        try:
            while True:
                event = events.get_nowait()
                kind = event[0]
                if kind == "status":
                    status_var.set(event[1])
                elif kind == "hits":
                    add_hits(event[1], event[2])
                elif kind == "progress":
                    meter.configure(maximum=event[2], value=event[1])
                    status_var.set(f"Checked {event[1]:,} of {event[2]:,} files "
                                   f"({state['hits']} found so far) ...")
                elif kind == "error":
                    finish("Something went wrong: " + event[1])
                elif kind == "done":
                    skipped, stopped = event[1], event[2]
                    if state["hits"]:
                        text = ("Close the programs listed, or select one and click "
                                "End selected process. Then delete and check again.")
                    else:
                        text = "Nothing found holding it."
                    if stopped:
                        text = "Stopped early; the file check is incomplete. " + text
                    else:
                        meter.configure(value=meter["maximum"])
                    if skipped:
                        text += (f" {skipped} system processes could not be inspected; "
                                 "right-click this program and choose Run as "
                                 "administrator to include them.")
                    finish(text)
        except queue.Empty:
            pass
        root.after(100, pump)

    def on_select(_event=None):
        end_btn.configure(state="normal" if tree.selection() else "disabled")

    def end_process():
        selected = tree.selection()
        if not selected:
            return
        pid, name = tree.item(selected[0], "values")[:2]
        if not messagebox.askyesno(
                "End process",
                f"End {name} (PID {pid}) and any programs it started?\n\n"
                "Unsaved work in that program will be lost."):
            return
        result = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                                capture_output=True, text=True,
                                creationflags=0x08000000)   # no console window
        if result.returncode == 0:
            for item in tree.get_children():
                if tree.item(item, "values")[0] == str(pid):
                    tree.delete(item)
            status_var.set(f"Ended {name} (PID {pid}). Click Check to confirm "
                           "nothing else holds it.")
            on_select()
        else:
            messagebox.showerror(
                "End process",
                (result.stderr or result.stdout).strip() or "taskkill failed.")

    check_btn.configure(command=start)
    stop_btn.configure(command=stop)
    end_btn.configure(command=end_process)
    entry.bind("<Return>", start)
    tree.bind("<<TreeviewSelect>>", on_select)

    root.after(100, pump)
    if initial:
        root.after(200, start)
    hook = globals().get("_gui_test_hook")   # used only by automated tests
    if hook:
        hook(root, tree, status_var, state)
    root.mainloop()
    return 0


def main():
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        sys.exit("who_locks.py needs 64-bit Python.")
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help", "/?"):
        print(__doc__)
        return 0
    # The packaged .exe has no console, so it always opens the window.
    if getattr(sys, "frozen", False) or not args or args[0] == "--gui":
        paths = [a for a in args if a != "--gui"]
        return run_gui(paths[0] if paths else None)
    found = False
    for target in args:
        found = report(target) or found
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
