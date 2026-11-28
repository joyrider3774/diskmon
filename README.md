# DiskMon

![DiskMon main window](docs/screenshot.png)

DiskMon is a small Windows disk I/O monitor. It shows, per drive, how fast data is read and written right now, how much has been read and written since the program started, and which processes and files are responsible.

It is a single native Win32 executable written in C++ with no external dependencies.

DiskMon was made with the help of [Claude](https://claude.ai), Anthropic's AI assistant.

## Features

### Drives (top list)

One row per fixed or removable drive, plus an **All drives** row:

| Column | Meaning |
|---|---|
| Read/s, Write/s | Current read and write speed |
| Total read, Total written | Bytes read and written since the program started (or since the last reset) |
| Top writer process | The process (or process group) that wrote the most data to the drive |
| Most written file | The file that received the most writes on the drive |

An **Other / unresolved** row appears when processes do I/O on network shares or on files whose name could not be resolved.

Selecting a drive filters the two lists below to that drive.

### Processes (middle list)

Every process that did file I/O, with read/s, write/s, total read and total written for the selected drive. It also has a **read** and **written** column for each drive, plus **Other**. Processes that have exited stay in the list, marked *Exited*.

- Click a column header to sort; an arrow shows the sort column and direction.
- Select a process to show its own most written files in the bottom list.
- Right-click a process for **Open folder in Explorer**, which opens the folder of its executable with the file selected, or **Copy executable path**. The path is recorded the first time the process does I/O, so this also works for processes that have exited.
- **Group processes by name**: when this is ticked, all processes with the same executable name (for example every `chrome.exe`) are combined into one row. Their reads, writes, speeds and per-file data are summed. The *Processes* column then shows how many processes are in the group.

### Most written files (bottom list)

The top 100 most written files for the selected drive, or for the selected process or group. Each row shows bytes written, bytes read, the process that wrote the most to the file, and the full path.

Right-click a file for **Open folder in Explorer**, which opens the folder with the file selected, or **Copy path**. If the file has since been deleted, the nearest folder that still exists is opened.

### Other

- **System tray**: minimizing hides the window to the tray. Click the tray icon to restore it, or right-click it for a menu. The tray tooltip shows the current total read and write speed.
- **Start with Windows** (Options menu): registers a Task Scheduler task that starts DiskMon at logon with administrator rights, without a UAC prompt.
- **Start minimized to tray** (Options menu): DiskMon starts hidden in the tray.
- **Monitoring time**: the status bar shows how long DiskMon has been monitoring, or the time since the last reset.
- **Reset counters**: sets all totals back to zero and forgets processes that have exited.
- **Count paging I/O**: see [How it measures](#how-it-measures).
- **Single instance**: starting DiskMon a second time brings the running window to the front.

## How it measures

DiskMon uses two different data sources, so drive totals and process/file totals will not match exactly.

**Drive speeds and totals** come from the Windows performance counters `LogicalDisk(X:)\Disk Read Bytes/sec` and `Disk Write Bytes/sec`. They measure the I/O that actually reaches the disk.

**Per-process and per-file numbers** come from a kernel ETW (Event Tracing for Windows) session that records file read and write requests. They measure the data each process *asked* to read or write. Each file is assigned to a drive by its path.

- A read served from the file cache counts for the process but never reaches the disk.
- *Paging I/O* is left out by default. This is the I/O the system does on behalf of applications: flushing cached writes to disk, and reading or writing memory-mapped files. Without this exclusion most cached writes would be counted twice, once for the application and once for the *System* process. Tick **Count paging I/O** to include it; this also makes writes through memory-mapped files visible.
- Files that were already open before DiskMon started are resolved through a file name rundown at startup. Any that remain unknown are shown as `<unresolved file 0x...>` under *Other / unresolved*.

Kernel tracing requires administrator rights, so DiskMon always asks for elevation (UAC) when started.

## Requirements

- Windows 10 or 11, 64-bit
- Administrator rights

## Building

DiskMon is built with the GCC toolchain from [MSYS2](https://www.msys2.org/) (UCRT64 environment).

1. Install MSYS2, then install the toolchain from an MSYS2 shell:

   ```sh
   pacman -S mingw-w64-ucrt-x86_64-gcc
   ```

2. Run the build script from a Windows command prompt:

   ```bat
   build.bat
   ```

   The script expects the toolchain in `C:\msys64\ucrt64\bin`. If MSYS2 is installed elsewhere, set `MSYS2_BIN` first:

   ```bat
   set MSYS2_BIN=D:\msys64\ucrt64\bin
   build.bat
   ```

The result is `diskmon.exe`. If `diskmon.ico` does not exist, the script first builds and runs `tools/mkicon.cpp` to generate it.

### GitHub Actions

[`.github/workflows/build.yml`](.github/workflows/build.yml) builds DiskMon on a Windows runner. It only runs when started manually: open the **Actions** tab, select **Build** and click **Run workflow**. It installs the UCRT64 gcc toolchain with [`msys2/setup-msys2`](https://github.com/msys2/setup-msys2) and runs `build.bat`.

Each run uploads `diskmon.exe` and `README.md` as a build artifact named `diskmon`, which you can download from the run's summary page.

### Distribution

Only `diskmon.exe` is needed. It is statically linked, so it needs no MSYS2 or GCC runtime DLLs. The manifest (administrator rights, visual styles) and the icon are embedded in it.

## Files

| File | Purpose |
|---|---|
| `diskmon.cpp` | The whole application |
| `diskmon.rc` | Resource script (manifest and icon) |
| `diskmon.manifest` | Requests administrator rights and common controls v6 |
| `diskmon.ico` | Application icon (generated) |
| `tools/mkicon.cpp` | Generates `diskmon.ico` |
| `docs/screenshot.png` | Screenshot used in this README |
| `build.bat` | Build script |
| `.github/workflows/build.yml` | GitHub Actions build workflow (manual) |

## Settings and system changes

- Settings are stored in `HKEY_CURRENT_USER\Software\DiskMon` (`StartMinimized`, `GroupByName`).
- **Start with Windows** creates a scheduled task named `DiskMon` (visible in Task Scheduler). Untick the option before deleting the program, or remove the task manually:

  ```bat
  schtasks /Delete /TN DiskMon /F
  ```

- While running, DiskMon uses two ETW sessions named `DiskMon Kernel Session` and, briefly at startup, `DiskMon Rundown Session`. Both are stopped when the program exits.
