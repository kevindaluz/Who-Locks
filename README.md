# Who Locks

Windows says *"The action can't be completed because the folder or a file in
it is open in another program"* and doesn't say which program. Who Locks
tells you.

Pick the folder or file you are trying to delete and it lists every process
holding it, why, and where:

| Why | Meaning |
| --- | --- |
| working directory | A process is "sitting" in the folder or a subfolder, such as a terminal that was started there. |
| open file | A process has a file inside it open. |
| running from | A program is running from inside it. |

You can then close those programs yourself, or select one and click
**End selected process** (it asks before doing anything).

## Download

Get `Who-Locks.exe` from the
[latest release](https://github.com/kevindaluz/who-locks/releases/latest). It is a
single file with nothing to install and no Python needed. Windows 10 or 11,
64-bit.

Drag a folder onto the exe to check it straight away, or double-click the exe
and use **Folder...** or **File...**.

### Why Windows warns about it

The exe is not code-signed, so SmartScreen shows "Windows protected your PC"
the first time. Click **More info**, then **Run anyway**. Some antivirus
products also flag single-file Python programs in general. You do not have to
take the exe on trust; see the next section.

## Checking that the exe matches this source

Nobody uploads the exe by hand. GitHub builds it from `who_locks.py` using
[the workflow in this repo](.github/workflows/build.yml), and each release
carries two proofs:

- **SHA-256**: `Who-Locks.exe.sha256` sits next to the exe. Compare it with
  `Get-FileHash Who-Locks.exe` in PowerShell.
- **Build provenance**: a signed attestation ties the exe to the exact commit
  and workflow run that produced it. With the
  [GitHub CLI](https://cli.github.com/):

  ```
  gh attestation verify Who-Locks.exe --repo kevindaluz/who-locks
  ```

The whole program is one file, [`who_locks.py`](who_locks.py), about 600
lines using only the Python standard library. It makes no network
connections and writes no files.

## Running from source

With 64-bit Python 3 on Windows, no packages needed:

```
python who_locks.py                  window
python who_locks.py "C:\some\folder" text report in the console
```

`Who-Locks.bat` opens the window through your installed Python.

To build the exe yourself:

```
pip install pyinstaller
python -m PyInstaller --onefile --windowed --name Who-Locks who_locks.py
```

## Limits

- **System processes.** Processes owned by Windows or by another user can
  only be inspected when Who Locks runs as administrator (right-click the
  exe, **Run as administrator**). A normal run tells you how many it skipped.
- **Directory handles.** A process that holds a handle on a folder itself,
  without sitting in it or having a file in it open, is not detected. Some
  file watchers do this.
- **Large folders are slow.** Working-directory results appear within
  seconds. The open-file check reads through every file and can take a
  minute or two on tens of thousands of files; **Stop** ends it early.
- **Ending a process loses its unsaved work**, and also ends the programs it
  started.

## How it works

- Working directories are read from each process's environment block (PEB).
- Open files come from the Windows Restart Manager, the service installers
  use to find "files in use".
- Running programs are matched by their executable path.

## License

[MIT](LICENSE)
