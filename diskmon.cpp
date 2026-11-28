// DiskMon - per-drive / per-process / per-file disk I/O monitor for Windows.
//
//  * Drive read/write speed + totals since start: PDH "LogicalDisk" counters
//    (physical I/O that actually reaches the volume).
//  * Per-process and per-file statistics: kernel ETW FileIo events
//    (I/O issued by processes, attributed via the file path to a drive).
//
// Requires administrator rights (kernel tracing). Build with build.bat.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <windowsx.h>
#include <sddl.h>
#include <commctrl.h>
#include <evntrace.h>
#include <evntcons.h>
#include <pdh.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef EVENT_TRACE_SYSTEM_LOGGER_MODE
#define EVENT_TRACE_SYSTEM_LOGGER_MODE 0x02000000
#endif
#ifndef EVENT_TRACE_FLAG_FILE_IO_INIT
#define EVENT_TRACE_FLAG_FILE_IO_INIT 0x04000000
#endif
#ifndef INVALID_PROCESSTRACE_HANDLE
#define INVALID_PROCESSTRACE_HANDLE ((TRACEHANDLE)INVALID_HANDLE_VALUE)
#endif

// ---------------------------------------------------------------------------
// Kernel provider GUIDs (classic NT kernel logger event classes)
// ---------------------------------------------------------------------------
static const GUID kFileIoGuid  = {0x90cbdc39, 0x4a3e, 0x11d1, {0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}};
static const GUID kProcessGuid = {0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};

// Our own session GUIDs (any unique value works for system-logger-mode sessions)
static const GUID kSessionGuid = {0x6b8a1d2e, 0x93c4, 0x4f0a, {0x9e, 0x31, 0x5a, 0x7c, 0x2b, 0x44, 0x10, 0xd1}};
static const GUID kRundownGuid = {0x6b8a1d2e, 0x93c4, 0x4f0a, {0x9e, 0x31, 0x5a, 0x7c, 0x2b, 0x44, 0x10, 0xd2}};
static const wchar_t* kSessionName = L"DiskMon Kernel Session";
static const wchar_t* kRundownName = L"DiskMon Rundown Session";

// FileIo opcodes
enum : UCHAR {
    OP_NAME = 0, OP_FILECREATE = 32, OP_FILEDELETE = 35, OP_FILERUNDOWN = 36,
    OP_CREATE = 64, OP_CLEANUP = 65, OP_CLOSE = 66, OP_READ = 67, OP_WRITE = 68,
};
static const ULONG IRP_PAGING_IO_FLAG = 0x00000002;

// ---------------------------------------------------------------------------
// Statistics model
// ---------------------------------------------------------------------------
static const int NBUCKET = 27;   // 0..25 = A:..Z:, 26 = other / unresolved
static const int OTHER = 26;
static const int TOPN = 100;

struct IoCount { uint64_t r = 0, w = 0; };

// I/O statistics of one process, or of a group of processes sharing the same name.
// All counters only grow (until "Reset counters"), which lets the UI keep its
// top lists up to date incrementally instead of rescanning everything each second.
struct Agg {
    bool isGroup = false;
    std::wstring name;
    IoCount drv[NBUCKET];
    IoCount tot;
    std::unordered_map<uint32_t, IoCount> files;   // file index -> I/O
    bool listed = false;   // has I/O -> present in g_procs / g_groups
    bool dirty = false;    // had I/O since the last UI tick (queued in g_dirtyAggs)
    // UI-thread only (accessed with g_lock held)
    IoCount prev[NBUCKET];
    double rr[NBUCKET] = {}, wr[NBUCKET] = {}, rrAll = 0, wrAll = 0;
    std::wstring image;        // full executable path, looked up once on first I/O
    bool imageTried = false;
};

struct GroupEntry;

struct ProcEntry : Agg {
    DWORD pid = 0;
    bool alive = true;
    GroupEntry* group = nullptr;   // assigned on first I/O
};

struct GroupEntry : Agg {
    int members = 0, running = 0;   // computed by the UI tick
};

struct FileEntry {
    std::wstring path;   // DOS path for display
    int bucket = OTHER;
    IoCount io;
    bool dirty = false;               // written since last UI tick (queued in g_dirtyFiles)
    bool inTopBucket = false, inTopAll = false;   // member of the incremental top lists
    ProcEntry* topProc = nullptr;     // process that wrote most to this file
    uint64_t topProcW = 0;
    GroupEntry* topGroup = nullptr;   // process-name group that wrote most to this file
    uint64_t topGroupW = 0;
};

static SRWLOCK g_lock = SRWLOCK_INIT;
static std::vector<ProcEntry*> g_procs;                  // processes that did I/O
static std::unordered_map<DWORD, ProcEntry*> g_pidMap;   // current process object per PID
static std::vector<GroupEntry*> g_groups;                // groups that did I/O
static std::unordered_map<std::wstring, GroupEntry*> g_groupMap;   // lower-case name -> group
static std::vector<Agg*> g_dirtyAggs;
static std::vector<uint32_t> g_dirtyFiles;
static bool g_bucketUsed[NBUCKET] = {};
static std::vector<FileEntry> g_files;
static std::unordered_map<std::wstring, uint32_t> g_fileIndex;   // lower-case NT path -> index
static std::unordered_map<uint64_t, std::wstring> g_keyNames;    // FileKey -> NT path (Name events)
static std::unordered_map<uint64_t, std::wstring> g_objNames;    // FileObject -> NT path (Create events)
static std::unordered_map<uint64_t, uint32_t> g_keyCache, g_objCache, g_unkCache;
static std::vector<std::pair<std::wstring, int>> g_devMap;      // lower-case "\device\harddiskvolumeN" -> bucket

static std::atomic<uint64_t> g_eventCount{0};
static std::atomic<bool> g_countPaging{false};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static std::wstring ToLower(const std::wstring& s) {
    std::wstring r(s);
    for (auto& c : r) c = (wchar_t)towlower(c);
    return r;
}

static std::wstring BaseName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == std::wstring::npos ? p : p.substr(i + 1);
}

static std::wstring FmtBytes(double b) {
    static const wchar_t* u[] = {L"B", L"KB", L"MB", L"GB", L"TB", L"PB"};
    int i = 0;
    while (b >= 1024.0 && i < 5) { b /= 1024.0; ++i; }
    wchar_t buf[64];
    if (i == 0) swprintf(buf, 64, L"%.0f %ls", b, u[i]);
    else swprintf(buf, 64, L"%.2f %ls", b, u[i]);
    return buf;
}
static std::wstring FmtRate(double b) { return FmtBytes(b) + L"/s"; }

static std::wstring BucketName(int b) {
    if (b < 0) return L"All drives";
    if (b == OTHER) return L"Other / unresolved";
    wchar_t s[3] = {(wchar_t)(L'A' + b), L':', 0};
    return s;
}

// Must be called with g_lock held.
static std::wstring NtToDos(const std::wstring& nt, int* bucket) {
    std::wstring low = ToLower(nt);
    for (auto& d : g_devMap) {
        const std::wstring& pre = d.first;
        if (low.size() >= pre.size() && low.compare(0, pre.size(), pre) == 0 &&
            (low.size() == pre.size() || low[pre.size()] == L'\\')) {
            *bucket = d.second;
            std::wstring r(1, (wchar_t)(L'A' + d.second));
            r += L':';
            r += nt.substr(pre.size());
            if (r.size() == 2) r += L'\\';
            return r;
        }
    }
    static const std::wstring mup = L"\\device\\mup\\";
    *bucket = OTHER;
    if (low.compare(0, mup.size(), mup) == 0) return L"\\\\" + nt.substr(mup.size());
    return nt;
}

static void RebuildDeviceMap() {
    std::vector<std::pair<std::wstring, int>> m;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        wchar_t dev[3] = {(wchar_t)(L'A' + i), L':', 0};
        wchar_t target[1024];
        if (QueryDosDeviceW(dev, target, 1024) == 0) continue;
        std::wstring t = target;
        if (t.compare(0, 4, L"\\??\\") == 0) continue;   // SUBST drive
        m.emplace_back(ToLower(t), i);
    }
    // Longest prefix first so "...Volume1" never shadows "...Volume10".
    std::sort(m.begin(), m.end(), [](auto& a, auto& b) { return a.first.size() > b.first.size(); });
    AcquireSRWLockExclusive(&g_lock);
    g_devMap.swap(m);
    ReleaseSRWLockExclusive(&g_lock);
}

// Must be called with g_lock held.
static uint32_t InternFile(const std::wstring& ntPath, bool resolved) {
    std::wstring key = ToLower(ntPath);
    auto it = g_fileIndex.find(key);
    if (it != g_fileIndex.end()) return it->second;
    FileEntry fe;
    if (resolved) fe.path = NtToDos(ntPath, &fe.bucket);
    else { fe.path = ntPath; fe.bucket = OTHER; }
    uint32_t idx = (uint32_t)g_files.size();
    g_files.push_back(std::move(fe));
    g_fileIndex.emplace(std::move(key), idx);
    return idx;
}

// Must be called with g_lock held.
static uint32_t ResolveFile(uint64_t key, uint64_t obj) {
    auto k = g_keyCache.find(key);
    if (k != g_keyCache.end()) return k->second;
    auto o = g_objCache.find(obj);
    if (o != g_objCache.end()) return o->second;
    auto n = g_keyNames.find(key);
    if (n != g_keyNames.end()) {
        uint32_t idx = InternFile(n->second, true);
        g_keyCache[key] = idx;
        return idx;
    }
    auto m = g_objNames.find(obj);
    if (m != g_objNames.end()) {
        uint32_t idx = InternFile(m->second, true);
        g_objCache[obj] = idx;
        return idx;
    }
    auto u = g_unkCache.find(key);
    if (u != g_unkCache.end()) return u->second;
    wchar_t buf[64];
    swprintf(buf, 64, L"<unresolved file 0x%llX>", (unsigned long long)key);
    uint32_t idx = InternFile(buf, false);
    g_unkCache[key] = idx;
    return idx;
}

// Full path of a running process's executable, or "" if it cannot be queried.
static std::wstring QueryImagePath(DWORD pid) {
    if (pid == 0 || pid == 0xFFFFFFFF) return std::wstring();
    if (pid == 4) {   // System: the kernel image
        wchar_t sys[MAX_PATH];
        UINT n = GetSystemDirectoryW(sys, MAX_PATH);
        return n && n < MAX_PATH ? std::wstring(sys) + L"\\ntoskrnl.exe" : std::wstring();
    }
    std::wstring path;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) {
        wchar_t buf[MAX_PATH * 2];
        DWORD sz = (DWORD)(sizeof(buf) / sizeof(buf[0]));
        if (QueryFullProcessImageNameW(h, 0, buf, &sz)) path.assign(buf, sz);
        CloseHandle(h);
    }
    return path;
}

static std::wstring QueryProcessName(DWORD pid) {
    if (pid == 0) return L"Idle";
    if (pid == 4) return L"System";
    if (pid == 0xFFFFFFFF) return L"<unknown>";
    std::wstring path = QueryImagePath(pid);
    return path.empty() ? L"<pid " + std::to_wstring(pid) + L">" : BaseName(path);
}

// Process objects live in g_pidMap; they only enter g_procs once they do I/O.
// Processes that exit without any I/O are deleted, so idle churn costs nothing.

// Must be called with g_lock held.
static ProcEntry* GetProc(DWORD pid) {
    auto it = g_pidMap.find(pid);
    if (it != g_pidMap.end()) return it->second;
    ProcEntry* p = new ProcEntry();
    p->pid = pid;
    p->name = QueryProcessName(pid);
    g_pidMap[pid] = p;
    return p;
}

// Must be called with g_lock held.
static GroupEntry* GroupOf(ProcEntry* p) {
    if (p->group) return p->group;
    std::wstring key = ToLower(p->name);
    auto it = g_groupMap.find(key);
    if (it != g_groupMap.end()) return p->group = it->second;
    GroupEntry* g = new GroupEntry();
    g->isGroup = true;
    g->name = p->name;
    g_groupMap.emplace(std::move(key), g);
    return p->group = g;
}

// Must be called with g_lock held. Returns the per-file counter of this process/group.
static IoCount& AddIo(Agg* a, int bucket, uint32_t fileIdx, bool isRead, uint32_t size) {
    IoCount& fc = a->files[fileIdx];
    if (isRead) { a->drv[bucket].r += size; a->tot.r += size; fc.r += size; }
    else { a->drv[bucket].w += size; a->tot.w += size; fc.w += size; }
    if (!a->dirty) { a->dirty = true; g_dirtyAggs.push_back(a); }
    return fc;
}

// Must be called with g_lock held.
static void ProcessStarted(DWORD pid, const std::wstring& name, bool isRundown) {
    auto it = g_pidMap.find(pid);
    if (it != g_pidMap.end()) {
        ProcEntry* old = it->second;
        if (isRundown || !old->listed) {   // same process (or nothing recorded yet): just refresh name
            if (!name.empty() && !old->group) old->name = name;
            old->alive = true;
            return;
        }
        old->alive = false;                // PID reused: keep old stats as exited entry
    }
    ProcEntry* p = new ProcEntry();
    p->pid = pid;
    p->name = name.empty() ? QueryProcessName(pid) : name;
    g_pidMap[pid] = p;
}

// Must be called with g_lock held.
static void ProcessEnded(DWORD pid) {
    auto it = g_pidMap.find(pid);
    if (it == g_pidMap.end()) return;
    ProcEntry* p = it->second;
    p->alive = false;
    if (!p->listed) {   // never did I/O: nothing to keep
        g_pidMap.erase(it);
        delete p;
    }
}

static void SnapshotProcesses() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    AcquireSRWLockExclusive(&g_lock);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (!g_pidMap.count(pe.th32ProcessID)) {
                ProcEntry* p = new ProcEntry();
                p->pid = pe.th32ProcessID;
                p->name = pe.th32ProcessID == 0 ? L"Idle" : pe.szExeFile;
                g_pidMap[p->pid] = p;
            }
        } while (Process32NextW(snap, &pe));
    }
    ReleaseSRWLockExclusive(&g_lock);
    CloseHandle(snap);
}

// ---------------------------------------------------------------------------
// ETW event callback
// ---------------------------------------------------------------------------
static void WINAPI OnEvent(PEVENT_RECORD ev) {
    g_eventCount.fetch_add(1, std::memory_order_relaxed);
    const GUID& g = ev->EventHeader.ProviderId;
    bool isFile = IsEqualGUID(g, kFileIoGuid) != 0;
    bool isProc = !isFile && IsEqualGUID(g, kProcessGuid) != 0;
    if (!isFile && !isProc) return;

    const BYTE* d = (const BYTE*)ev->UserData;
    const ULONG len = ev->UserDataLength;
    const ULONG ps = (ev->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    const UCHAR op = ev->EventHeader.EventDescriptor.Opcode;

    auto rdPtr = [&](ULONG off) -> uint64_t {
        if (off + ps > len) return 0;
        if (ps == 8) { uint64_t v; memcpy(&v, d + off, 8); return v; }
        uint32_t v; memcpy(&v, d + off, 4); return v;
    };
    auto rd32 = [&](ULONG off) -> uint32_t {
        if (off + 4 > len) return 0;
        uint32_t v; memcpy(&v, d + off, 4); return v;
    };
    auto rdWStr = [&](ULONG off) -> std::wstring {
        if (off >= len) return std::wstring();
        size_t maxc = (len - off) / sizeof(wchar_t);
        std::wstring s(maxc, L'\0');
        memcpy(&s[0], d + off, maxc * sizeof(wchar_t));
        s.resize(wcsnlen(s.c_str(), maxc));
        return s;
    };

    if (isFile) {
        switch (op) {
        case OP_READ:
        case OP_WRITE: {
            // Offset(u64) IrpPtr FileObject FileKey TTID(u32) IoSize(u32) IoFlags(u32)
            ULONG base = 8 + 3 * ps;
            if (len < base + 12) return;
            uint64_t obj = rdPtr(8 + ps);
            uint64_t key = rdPtr(8 + 2 * ps);
            uint32_t size = rd32(base + 4);
            uint32_t flags = rd32(base + 8);
            if ((flags & IRP_PAGING_IO_FLAG) && !g_countPaging.load(std::memory_order_relaxed)) return;
            if (size == 0) return;
            DWORD pid = ev->EventHeader.ProcessId;
            const bool isRead = op == OP_READ;
            AcquireSRWLockExclusive(&g_lock);
            uint32_t idx = ResolveFile(key, obj);
            FileEntry& f = g_files[idx];
            ProcEntry* p = GetProc(pid);
            GroupEntry* gr = GroupOf(p);
            if (!p->listed) { p->listed = true; g_procs.push_back(p); }
            if (!gr->listed) { gr->listed = true; g_groups.push_back(gr); }
            g_bucketUsed[f.bucket] = true;
            IoCount& pf = AddIo(p, f.bucket, idx, isRead, size);
            IoCount& gf = AddIo(gr, f.bucket, idx, isRead, size);
            if (isRead) {
                f.io.r += size;
            } else {
                f.io.w += size;
                if (!f.dirty) { f.dirty = true; g_dirtyFiles.push_back(idx); }
                if (pf.w > f.topProcW) { f.topProcW = pf.w; f.topProc = p; }
                if (gf.w > f.topGroupW) { f.topGroupW = gf.w; f.topGroup = gr; }
            }
            ReleaseSRWLockExclusive(&g_lock);
            break;
        }
        case OP_NAME:
        case OP_FILECREATE:
        case OP_FILERUNDOWN: {
            uint64_t key = rdPtr(0);
            std::wstring name = rdWStr(ps);
            if (name.empty()) return;
            AcquireSRWLockExclusive(&g_lock);
            g_keyNames[key] = std::move(name);
            g_keyCache.erase(key);
            g_unkCache.erase(key);
            ReleaseSRWLockExclusive(&g_lock);
            break;
        }
        case OP_FILEDELETE: {
            uint64_t key = rdPtr(0);
            AcquireSRWLockExclusive(&g_lock);
            g_keyNames.erase(key);
            g_keyCache.erase(key);
            g_unkCache.erase(key);
            ReleaseSRWLockExclusive(&g_lock);
            break;
        }
        case OP_CREATE: {
            // IrpPtr FileObject TTID CreateOptions FileAttributes ShareAccess OpenPath
            uint64_t obj = rdPtr(ps);
            std::wstring path = rdWStr(2 * ps + 16);
            if (path.empty()) return;
            AcquireSRWLockExclusive(&g_lock);
            g_objNames[obj] = std::move(path);
            g_objCache.erase(obj);
            ReleaseSRWLockExclusive(&g_lock);
            break;
        }
        case OP_CLOSE: {
            uint64_t obj = rdPtr(ps);
            AcquireSRWLockExclusive(&g_lock);
            g_objNames.erase(obj);
            g_objCache.erase(obj);
            ReleaseSRWLockExclusive(&g_lock);
            break;
        }
        default:
            break;
        }
        return;
    }

    // Process events: 1 = Start, 2 = End, 3 = DCStart
    if (op == 1 || op == 3) {
        if (len < ps + 16) return;
        DWORD pid = rd32(ps);
        // UniqueProcessKey, ProcessId, ParentId, SessionId, ExitStatus, DirectoryTableBase
        ULONG off = ps + 16 + ps;
        if (ev->EventHeader.EventDescriptor.Version >= 4) off += 4;   // Flags
        std::wstring name;
        if (off + 4 <= len) {
            if (rd32(off) == 0) off += 4;   // no SID
            else {
                off += 2 * ps;               // TOKEN_USER header
                if (off + 8 <= len) off += 8 + 4 * (ULONG)d[off + 1];
                else off = len;
            }
            if (off < len) {
                const char* s = (const char*)d + off;
                size_t n = strnlen(s, len - off);
                if (n > 0) {
                    int wn = MultiByteToWideChar(CP_ACP, 0, s, (int)n, nullptr, 0);
                    name.resize(wn);
                    MultiByteToWideChar(CP_ACP, 0, s, (int)n, &name[0], wn);
                }
            }
        }
        AcquireSRWLockExclusive(&g_lock);
        ProcessStarted(pid, name, op == 3);
        ReleaseSRWLockExclusive(&g_lock);
    } else if (op == 2) {
        if (len < ps + 4) return;
        DWORD pid = rd32(ps);
        AcquireSRWLockExclusive(&g_lock);
        ProcessEnded(pid);
        ReleaseSRWLockExclusive(&g_lock);
    }
}

// ---------------------------------------------------------------------------
// ETW session management
// ---------------------------------------------------------------------------
struct TraceProps {
    EVENT_TRACE_PROPERTIES p;
    wchar_t name[256];
};

static void InitProps(TraceProps* tp, const GUID* guid, ULONG flags) {
    ZeroMemory(tp, sizeof(*tp));
    tp->p.Wnode.BufferSize = sizeof(*tp);
    tp->p.LoggerNameOffset = offsetof(TraceProps, name);
    if (guid) {
        tp->p.Wnode.Guid = *guid;
        tp->p.Wnode.ClientContext = 1;
        tp->p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        tp->p.BufferSize = 256;   // KB
        tp->p.MinimumBuffers = 32;
        tp->p.MaximumBuffers = 512;
        tp->p.FlushTimer = 1;
        tp->p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        tp->p.EnableFlags = flags;
    }
}

static void StopSessionByName(const wchar_t* name) {
    TraceProps tp;
    InitProps(&tp, nullptr, 0);
    ControlTraceW(0, name, &tp.p, EVENT_TRACE_CONTROL_STOP);
}

static ULONG StartSession(const wchar_t* name, const GUID& guid, ULONG flags, TRACEHANDLE* h) {
    TraceProps tp;
    InitProps(&tp, &guid, flags);
    ULONG st = StartTraceW(h, name, &tp.p);
    if (st == ERROR_ALREADY_EXISTS) {   // stale session from a previous crash
        StopSessionByName(name);
        InitProps(&tp, &guid, flags);
        st = StartTraceW(h, name, &tp.p);
    }
    return st;
}

static TRACEHANDLE OpenConsumer(const wchar_t* name) {
    EVENT_TRACE_LOGFILEW lf;
    ZeroMemory(&lf, sizeof(lf));
    lf.LoggerName = (LPWSTR)name;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = OnEvent;
    return OpenTraceW(&lf);
}

static DWORD WINAPI ConsumerThread(LPVOID param) {
    TRACEHANDLE h = (TRACEHANDLE)(uintptr_t)param;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    ProcessTrace(&h, 1, nullptr, nullptr);
    return 0;
}

static TRACEHANDLE g_session = 0, g_consumer = INVALID_PROCESSTRACE_HANDLE;
static HANDLE g_consumerThread = nullptr;

// Short-lived second session: stopping it makes the kernel emit FileRundown
// events with the names of all files that were already open before we started.
static DWORD WINAPI RundownThread(LPVOID) {
    StopSessionByName(kRundownName);
    TRACEHANDLE s = 0;
    if (StartSession(kRundownName, kRundownGuid, EVENT_TRACE_FLAG_DISK_IO | EVENT_TRACE_FLAG_DISK_FILE_IO, &s) != ERROR_SUCCESS)
        return 0;
    TRACEHANDLE c = OpenConsumer(kRundownName);
    if (c == INVALID_PROCESSTRACE_HANDLE) { StopSessionByName(kRundownName); return 0; }
    HANDLE t = CreateThread(nullptr, 0, ConsumerThread, (LPVOID)(uintptr_t)c, 0, nullptr);
    Sleep(300);
    StopSessionByName(kRundownName);
    if (t) { WaitForSingleObject(t, 15000); CloseHandle(t); }
    CloseTrace(c);
    return 0;
}

static ULONG StartTracing() {
    ULONG flags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_DISK_IO | EVENT_TRACE_FLAG_DISK_FILE_IO |
                  EVENT_TRACE_FLAG_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT;
    ULONG st = StartSession(kSessionName, kSessionGuid, flags, &g_session);
    if (st != ERROR_SUCCESS) return st;
    g_consumer = OpenConsumer(kSessionName);
    if (g_consumer == INVALID_PROCESSTRACE_HANDLE) {
        st = GetLastError();
        StopSessionByName(kSessionName);
        return st ? st : ERROR_INVALID_HANDLE;
    }
    g_consumerThread = CreateThread(nullptr, 0, ConsumerThread, (LPVOID)(uintptr_t)g_consumer, 0, nullptr);
    HANDLE rt = CreateThread(nullptr, 0, RundownThread, nullptr, 0, nullptr);
    if (rt) CloseHandle(rt);
    return ERROR_SUCCESS;
}

static void StopTracing() {
    StopSessionByName(kSessionName);
    if (g_consumer != INVALID_PROCESSTRACE_HANDLE) { CloseTrace(g_consumer); g_consumer = INVALID_PROCESSTRACE_HANDLE; }
    if (g_consumerThread) { WaitForSingleObject(g_consumerThread, 3000); CloseHandle(g_consumerThread); g_consumerThread = nullptr; }
}

static uint64_t QueryLostEvents() {
    TraceProps tp;
    InitProps(&tp, nullptr, 0);
    if (ControlTraceW(0, kSessionName, &tp.p, EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS) return 0;
    return (uint64_t)tp.p.EventsLost + tp.p.RealTimeBuffersLost;
}

// ---------------------------------------------------------------------------
// Drives (PDH)
// ---------------------------------------------------------------------------
struct DriveInfo {
    int bucket;
    std::wstring label, type;
    PDH_HCOUNTER rc = nullptr, wc = nullptr;
    double rr = 0, wr = 0;
};
struct DriveTotals { bool seen = false; uint64_t baseR = 0, baseW = 0, carryR = 0, carryW = 0, totR = 0, totW = 0; };

static PDH_HQUERY g_query = nullptr;
static std::vector<DriveInfo> g_drives;
static DriveTotals g_driveTotals[26];
static DWORD g_driveMask = 0xFFFFFFFF;

static void UpdateTotal(PDH_HCOUNTER c, bool seen, uint64_t& base, uint64_t& carry, uint64_t& tot) {
    PDH_RAW_COUNTER raw;
    if (!c || PdhGetRawCounterValue(c, nullptr, &raw) != ERROR_SUCCESS) return;
    uint64_t v = (uint64_t)raw.FirstValue;
    if (!seen) { base = v; carry = 0; tot = 0; return; }
    if (v < base) { carry = tot; base = v; }   // counter reset (e.g. media re-inserted)
    tot = carry + (v - base);
}

static void SampleDrives(bool initial) {
    if (!g_query) return;
    PdhCollectQueryData(g_query);
    for (auto& d : g_drives) {
        DriveTotals& t = g_driveTotals[d.bucket];
        UpdateTotal(d.rc, t.seen, t.baseR, t.carryR, t.totR);
        UpdateTotal(d.wc, t.seen, t.baseW, t.carryW, t.totW);
        t.seen = true;
        if (initial) continue;
        PDH_FMT_COUNTERVALUE v;
        d.rr = (PdhGetFormattedCounterValue(d.rc, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, nullptr, &v) == ERROR_SUCCESS) ? v.doubleValue : 0;
        d.wr = (PdhGetFormattedCounterValue(d.wc, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, nullptr, &v) == ERROR_SUCCESS) ? v.doubleValue : 0;
    }
}

static bool RefreshDrives() {
    DWORD mask = GetLogicalDrives();
    if (mask == g_driveMask && g_query) return false;
    g_driveMask = mask;
    if (g_query) { PdhCloseQuery(g_query); g_query = nullptr; }
    g_drives.clear();
    PdhOpenQueryW(nullptr, 0, &g_query);
    UINT oldMode = SetErrorMode(SEM_FAILCRITICALERRORS);
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        wchar_t root[4] = {(wchar_t)(L'A' + i), L':', L'\\', 0};
        UINT type = GetDriveTypeW(root);
        if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) continue;
        DriveInfo d;
        d.bucket = i;
        d.type = type == DRIVE_FIXED ? L"Fixed" : L"Removable";
        wchar_t vol[MAX_PATH + 1] = L"", fs[MAX_PATH + 1] = L"";
        if (GetVolumeInformationW(root, vol, MAX_PATH + 1, nullptr, nullptr, nullptr, fs, MAX_PATH + 1)) {
            d.label = vol;
            if (fs[0]) d.type += L" (" + std::wstring(fs) + L")";
        }
        wchar_t path[128];
        swprintf(path, 128, L"\\LogicalDisk(%lc:)\\Disk Read Bytes/sec", (wchar_t)(L'A' + i));
        if (PdhAddEnglishCounterW(g_query, path, 0, &d.rc) != ERROR_SUCCESS) d.rc = nullptr;
        swprintf(path, 128, L"\\LogicalDisk(%lc:)\\Disk Write Bytes/sec", (wchar_t)(L'A' + i));
        if (PdhAddEnglishCounterW(g_query, path, 0, &d.wc) != ERROR_SUCCESS) d.wc = nullptr;
        g_drives.push_back(d);
    }
    SetErrorMode(oldMode);
    SampleDrives(true);
    RebuildDeviceMap();
    return true;
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------
enum { IDC_DRIVES = 101, IDC_PROCS, IDC_FILES, IDC_PAGING, IDC_RESET, IDC_STATUS, IDC_LBL1, IDC_LBL2, IDC_LBL3, IDC_GROUP };
enum { IDM_RESET = 201, IDM_TOTRAY, IDM_EXIT, IDM_AUTOSTART, IDM_STARTMIN, IDM_SHOW, IDM_OPENFOLDER, IDM_COPYPATH };
static const UINT_PTR TIMER_ID = 1;
static const UINT WM_TRAY = WM_APP + 1;        // tray icon callback
static const UINT WM_SHOWME = WM_APP + 2;      // sent by a second instance
static const UINT WM_AUTOSTART_STATE = WM_APP + 3;
static const wchar_t* kWndClass = L"DiskMonWnd";
static const wchar_t* kRegKey = L"Software\\DiskMon";
static const wchar_t* kTaskName = L"DiskMon";

static UINT g_msgTaskbarCreated = 0;
static NOTIFYICONDATAW g_nid;
static HICON g_iconBig, g_iconSmall;
static ULONGLONG g_monitorStart = 0;
static bool g_resetDone = false;
static bool g_autostart = false, g_startMinimized = false;

// ---------------------------------------------------------------------------
// Settings (HKCU\Software\DiskMon)
// ---------------------------------------------------------------------------
static DWORD RegGetDword(const wchar_t* name, DWORD def) {
    DWORD v = 0, sz = sizeof(v);
    if (RegGetValueW(HKEY_CURRENT_USER, kRegKey, name, RRF_RT_REG_DWORD, nullptr, &v, &sz) != ERROR_SUCCESS) return def;
    return v;
}
static void RegSetDword(const wchar_t* name, DWORD v) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRegKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS) return;
    RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(k);
}

// ---------------------------------------------------------------------------
// Autostart via Task Scheduler (an elevated app in the Run key is silently
// skipped by Windows, a scheduled task with highest privileges is not).
// ---------------------------------------------------------------------------
static DWORD RunHidden(std::wstring cmd) {
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return (DWORD)-1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static std::wstring SchtasksCmd(const std::wstring& args) {
    wchar_t dir[MAX_PATH];
    GetSystemDirectoryW(dir, MAX_PATH);
    return L"\"" + std::wstring(dir) + L"\\schtasks.exe\" " + args;
}

static bool TaskExists() {
    return RunHidden(SchtasksCmd(L"/Query /TN \"" + std::wstring(kTaskName) + L"\"")) == 0;
}

static bool DeleteAutostartTask() {
    return RunHidden(SchtasksCmd(L"/Delete /TN \"" + std::wstring(kTaskName) + L"\" /F")) == 0;
}

static std::wstring XmlEscape(const std::wstring& s) {
    std::wstring r;
    for (wchar_t c : s) {
        switch (c) {
        case L'&': r += L"&amp;"; break;
        case L'<': r += L"&lt;"; break;
        case L'>': r += L"&gt;"; break;
        case L'"': r += L"&quot;"; break;
        default: r += c;
        }
    }
    return r;
}

static std::wstring CurrentUserSid() {
    std::wstring result;
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return result;
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::vector<BYTE> buf(len);
    if (len && GetTokenInformation(tok, TokenUser, buf.data(), len, &len)) {
        LPWSTR s = nullptr;
        if (ConvertSidToStringSidW(((TOKEN_USER*)buf.data())->User.Sid, &s)) { result = s; LocalFree(s); }
    }
    CloseHandle(tok);
    return result;
}

static bool CreateAutostartTask() {
    wchar_t exe[MAX_PATH * 2];
    GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    std::wstring sid = CurrentUserSid();
    if (sid.empty()) return false;
    std::wstring xml =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Description>Starts DiskMon disk I/O monitor at logon.</Description></RegistrationInfo>\r\n"
        L"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + sid + L"</UserId><Delay>PT5S</Delay></LogonTrigger></Triggers>\r\n"
        L"  <Principals><Principal id=\"Author\"><UserId>" + sid + L"</UserId><LogonType>InteractiveToken</LogonType>"
        L"<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
        L"  <Settings>\r\n"
        L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        L"    <StartWhenAvailable>false</StartWhenAvailable>\r\n"
        L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        L"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n"
        L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        L"    <Enabled>true</Enabled>\r\n"
        L"    <Hidden>false</Hidden>\r\n"
        L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        L"    <WakeToRun>false</WakeToRun>\r\n"
        L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        L"    <Priority>5</Priority>\r\n"
        L"  </Settings>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>" + XmlEscape(exe) + L"</Command></Exec></Actions>\r\n"
        L"</Task>\r\n";
    wchar_t tmpDir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring tmp = std::wstring(tmpDir) + L"diskmon_task.xml";
    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD written;
    wchar_t bom = 0xFEFF;
    WriteFile(f, &bom, sizeof(bom), &written, nullptr);
    WriteFile(f, xml.c_str(), (DWORD)(xml.size() * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(f);
    DWORD code = RunHidden(SchtasksCmd(L"/Create /TN \"" + std::wstring(kTaskName) + L"\" /XML \"" + tmp + L"\" /F"));
    DeleteFileW(tmp.c_str());
    return code == 0;
}

// Background check at startup; re-registers the task so it points at the current exe location.
static DWORD WINAPI AutostartCheckThread(LPVOID hwnd) {
    bool exists = TaskExists();
    if (exists) CreateAutostartTask();
    PostMessageW((HWND)hwnd, WM_AUTOSTART_STATE, exists ? 1 : 0, 0);
    return 0;
}

static std::wstring FmtElapsed(ULONGLONG ms) {
    ULONGLONG s = ms / 1000;
    wchar_t buf[64];
    if (s >= 86400)
        swprintf(buf, 64, L"%llud %02llu:%02llu:%02llu", s / 86400, (s / 3600) % 24, (s / 60) % 60, s % 60);
    else
        swprintf(buf, 64, L"%02llu:%02llu:%02llu", s / 3600, (s / 60) % 60, s % 60);
    return buf;
}

static HINSTANCE g_inst;
static HWND g_hwnd, g_lvDrives, g_lvProcs, g_lvFiles, g_lblDrives, g_lblProcs, g_lblFiles, g_chkPaging, g_chkGroup,
    g_btnReset, g_status;
static HFONT g_font;
static int g_dpi = 96;
static int S(int v) { return MulDiv(v, g_dpi, 96); }

typedef std::vector<std::wstring> Row;
static std::vector<Row> g_driveRows, g_fileRows;
static std::vector<int> g_driveRowBucket;

// Process list rows hold numbers only; text is formatted on demand for visible rows.
struct ProcRow {
    Agg* a;
    uint64_t tr, tw;
    double rr, wr;
    DWORD idOrCount;   // PID, or number of processes in a group
    int running;       // 1/0 for a process, number of running members for a group
};
static std::vector<ProcRow> g_procRowData;

// Incremental top lists (UI thread, g_lock held): [0..NBUCKET-1] per drive, [NBUCKET] all drives.
static std::vector<uint32_t> g_topFiles[NBUCKET + 1];
static ProcEntry* g_topProc[NBUCKET + 1];
static GroupEntry* g_topGroup[NBUCKET + 1];
static std::vector<Agg*> g_rateAggs;   // aggregates whose rates were non-zero last tick

static bool g_groupByName = false;
static int g_selBucket = -1;           // -1 = all drives
static Agg* g_selProc = nullptr;       // selected process or group
static int g_sortCol = 5;
static bool g_sortDesc = true;
static bool g_updating = false;
static LARGE_INTEGER g_lastTick, g_qpf;
static int g_tickCount = 0;

static void AddColumns(HWND lv, const std::vector<std::pair<const wchar_t*, int>>& cols, const std::vector<int>& rightAligned) {
    for (size_t i = 0; i < cols.size(); ++i) {
        LVCOLUMNW c = {};
        c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
        c.fmt = std::find(rightAligned.begin(), rightAligned.end(), (int)i) != rightAligned.end() ? LVCFMT_RIGHT : LVCFMT_LEFT;
        c.pszText = (LPWSTR)cols[i].first;
        c.cx = S(cols[i].second);
        SendMessageW(lv, LVM_INSERTCOLUMNW, i, (LPARAM)&c);
    }
}

static HWND MakeList(HWND parent, int id) {
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                              0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
    SendMessageW(lv, WM_SETFONT, (WPARAM)g_font, TRUE);
    return lv;
}

static HWND MakeLabel(HWND parent, int id, const wchar_t* text) {
    HWND h = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS,
                             0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, (WPARAM)g_font, TRUE);
    return h;
}

static void SetRows(HWND lv, size_t n) {
    ListView_SetItemCountEx(lv, (int)n, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
    InvalidateRect(lv, nullptr, FALSE);
}

static void SelectRow(HWND lv, int idx) {
    g_updating = true;
    ListView_SetItemState(lv, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (idx >= 0) ListView_SetItemState(lv, idx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    g_updating = false;
}

// ---------------------------------------------------------------------------
// Tray icon / menus
// ---------------------------------------------------------------------------
static void TrayAdd() {
    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = g_iconSmall;
    lstrcpynW(g_nid.szTip, L"DiskMon", ARRAYSIZE(g_nid.szTip));
    Shell_NotifyIconW(NIM_ADD, &g_nid);
}

static void TraySetTip(const std::wstring& tip) {
    g_nid.uFlags = NIF_TIP;
    lstrcpynW(g_nid.szTip, tip.c_str(), ARRAYSIZE(g_nid.szTip));
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void RefreshView();

static void ShowFromTray() {
    ShowWindow(g_hwnd, SW_SHOW);
    if (IsIconic(g_hwnd)) ShowWindow(g_hwnd, SW_RESTORE);
    SetForegroundWindow(g_hwnd);
    RefreshView();   // lists are not rebuilt while hidden
}

static void UpdateMenuChecks() {
    HMENU m = GetMenu(g_hwnd);
    CheckMenuItem(m, IDM_AUTOSTART, MF_BYCOMMAND | (g_autostart ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(m, IDM_STARTMIN, MF_BYCOMMAND | (g_startMinimized ? MF_CHECKED : MF_UNCHECKED));
}

static HMENU BuildMainMenu() {
    HMENU bar = CreateMenu();
    HMENU file = CreatePopupMenu();
    AppendMenuW(file, MF_STRING, IDM_RESET, L"&Reset counters");
    AppendMenuW(file, MF_STRING, IDM_TOTRAY, L"&Minimize to tray");
    AppendMenuW(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file, MF_STRING, IDM_EXIT, L"E&xit");
    HMENU opts = CreatePopupMenu();
    AppendMenuW(opts, MF_STRING, IDM_AUTOSTART, L"Start with &Windows");
    AppendMenuW(opts, MF_STRING, IDM_STARTMIN, L"Start minimized to &tray");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)file, L"&File");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)opts, L"&Options");
    return bar;
}

static void ShowTrayMenu() {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, IDM_SHOW, L"&Show DiskMon");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (g_autostart ? MF_CHECKED : 0), IDM_AUTOSTART, L"Start with &Windows");
    AppendMenuW(m, MF_STRING | (g_startMinimized ? MF_CHECKED : 0), IDM_STARTMIN, L"Start minimized to &tray");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, IDM_EXIT, L"E&xit");
    SetMenuDefaultItem(m, IDM_SHOW, FALSE);
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(g_hwnd);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, g_hwnd, nullptr);
    PostMessageW(g_hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
}

static void ToggleAutostart() {
    HCURSOR old = SetCursor(LoadCursorW(nullptr, (LPCWSTR)IDC_WAIT));
    bool ok = g_autostart ? DeleteAutostartTask() : CreateAutostartTask();
    g_autostart = TaskExists();
    SetCursor(old);
    if (!ok)
        MessageBoxW(g_hwnd, g_autostart ? L"Could not remove the DiskMon autostart task."
                                        : L"Could not create the DiskMon autostart task in Task Scheduler.",
                    L"DiskMon", MB_ICONWARNING);
    UpdateMenuChecks();
}

static void Layout() {
    RECT rc;
    GetClientRect(g_hwnd, &rc);
    SendMessageW(g_status, WM_SIZE, 0, 0);
    int parts[2] = {S(250), -1};
    SendMessageW(g_status, SB_SETPARTS, 2, (LPARAM)parts);
    RECT sr;
    GetWindowRect(g_status, &sr);
    int statusH = sr.bottom - sr.top;
    int m = S(8), lblH = S(20), W = rc.right - 2 * m;
    int y = m;
    MoveWindow(g_chkPaging, m, y, S(400), S(22), TRUE);
    MoveWindow(g_chkGroup, m + S(410), y, S(300), S(22), TRUE);
    MoveWindow(g_btnReset, rc.right - m - S(130), y - S(1), S(130), S(26), TRUE);
    y += S(30);
    int avail = rc.bottom - statusH - m - y;
    int drivesH = S(150), filesH = S(250);
    int procsH = avail - drivesH - filesH - 3 * lblH - 2 * m;
    if (procsH < S(100)) {
        procsH = S(100);
        int rest = avail - procsH - 3 * lblH - 2 * m;
        drivesH = std::max(S(60), rest * 3 / 8);
        filesH = std::max(S(60), rest - drivesH);
    }
    MoveWindow(g_lblDrives, m, y, W, lblH, TRUE); y += lblH;
    MoveWindow(g_lvDrives, m, y, W, drivesH, TRUE); y += drivesH + m;
    MoveWindow(g_lblProcs, m, y, W, lblH, TRUE); y += lblH;
    MoveWindow(g_lvProcs, m, y, W, procsH, TRUE); y += procsH + m;
    MoveWindow(g_lblFiles, m, y, W, lblH, TRUE); y += lblH;
    MoveWindow(g_lvFiles, m, y, W, filesH, TRUE);
}

// Must be called with g_lock held (reads names).
static std::wstring AggLabel(const Agg* a) {
    if (a->isGroup) {
        int n = static_cast<const GroupEntry*>(a)->members;
        return a->name + L" (" + std::to_wstring(n) + (n == 1 ? L" process)" : L" processes)");
    }
    return a->name + L" (PID " + std::to_wstring(static_cast<const ProcEntry*>(a)->pid) + L")";
}


// Process list: fixed columns 0..6, then a "read"/"written" pair per drive bucket.
static const int PROC_FIXED_COLS = 7;
static std::vector<int> g_procDriveCols;

static void SyncProcColumns() {
    std::vector<int> want;
    for (auto& d : g_drives) want.push_back(d.bucket);
    want.push_back(OTHER);
    if (want == g_procDriveCols) return;
    for (int i = PROC_FIXED_COLS + 2 * (int)g_procDriveCols.size() - 1; i >= PROC_FIXED_COLS; --i)
        SendMessageW(g_lvProcs, LVM_DELETECOLUMN, i, 0);
    g_procDriveCols = want;
    int col = PROC_FIXED_COLS;
    for (int b : want) {
        std::wstring name = b == OTHER ? L"Other" : BucketName(b);
        std::wstring hdr[2] = {name + L" read", name + L" written"};
        for (auto& h : hdr) {
            LVCOLUMNW c = {};
            c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
            c.fmt = LVCFMT_RIGHT;
            c.pszText = (LPWSTR)h.c_str();
            c.cx = S(95);
            SendMessageW(g_lvProcs, LVM_INSERTCOLUMNW, col++, (LPARAM)&c);
        }
    }
    if (g_sortCol >= col) { g_sortCol = 5; g_sortDesc = true; }
}

// Show the sort arrow on the current sort column of the process list.
static void UpdateSortArrows() {
    HWND hdr = ListView_GetHeader(g_lvProcs);
    int n = Header_GetItemCount(hdr);
    for (int i = 0; i < n; ++i) {
        HDITEMW it = {};
        it.mask = HDI_FORMAT;
        if (!SendMessageW(hdr, HDM_GETITEMW, i, (LPARAM)&it)) continue;
        int fmt = it.fmt & ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == g_sortCol) fmt |= g_sortDesc ? HDF_SORTDOWN : HDF_SORTUP;
        if (fmt != it.fmt) {
            it.fmt = fmt;
            SendMessageW(hdr, HDM_SETITEMW, i, (LPARAM)&it);
        }
    }
}

// ---------------------------------------------------------------------------
// Periodic update. Work per tick is proportional to what changed during the
// last second (dirty lists), not to everything seen since the program started.
// ---------------------------------------------------------------------------
template <class T>
static void UpdateTopWriters(T* a, T** tops) {
    for (int b = 0; b < NBUCKET; ++b)
        if (a->drv[b].w && (!tops[b] || a->drv[b].w > tops[b]->drv[b].w)) tops[b] = a;
    if (a->tot.w && (!tops[NBUCKET] || a->tot.w > tops[NBUCKET]->tot.w)) tops[NBUCKET] = a;
}

// Must be called with g_lock held.
static void UpdateRates(double dt) {
    for (Agg* a : g_rateAggs) {
        if (a->dirty) continue;   // recomputed below
        for (int b = 0; b < NBUCKET; ++b) a->rr[b] = a->wr[b] = 0;
        a->rrAll = a->wrAll = 0;
    }
    g_rateAggs.clear();
    for (Agg* a : g_dirtyAggs) {
        a->dirty = false;
        a->rrAll = a->wrAll = 0;
        for (int b = 0; b < NBUCKET; ++b) {
            a->rr[b] = (double)(a->drv[b].r - a->prev[b].r) / dt;
            a->wr[b] = (double)(a->drv[b].w - a->prev[b].w) / dt;
            a->prev[b] = a->drv[b];
            a->rrAll += a->rr[b];
            a->wrAll += a->wr[b];
        }
        g_rateAggs.push_back(a);
        if (a->isGroup) {
            UpdateTopWriters(static_cast<GroupEntry*>(a), g_topGroup);
        } else {
            ProcEntry* p = static_cast<ProcEntry*>(a);
            UpdateTopWriters(p, g_topProc);
            // Remember the executable path while the process is still running,
            // so the folder can still be opened after it has exited.
            if (!p->imageTried && p->alive) {
                p->imageTried = true;
                p->image = QueryImagePath(p->pid);
            }
            if (p->group && p->group->image.empty() && !p->image.empty()) p->group->image = p->image;
        }
    }
    g_dirtyAggs.clear();
}

// Must be called with g_lock held. Counters only grow, so a file outside a top
// list can only enter it by being written to: merging the dirty files is exact.
static void UpdateTopFiles() {
    bool touched[NBUCKET + 1] = {};
    for (uint32_t idx : g_dirtyFiles) {
        FileEntry& f = g_files[idx];
        f.dirty = false;
        if (!f.inTopBucket) { f.inTopBucket = true; g_topFiles[f.bucket].push_back(idx); }
        if (!f.inTopAll) { f.inTopAll = true; g_topFiles[NBUCKET].push_back(idx); }
        touched[f.bucket] = touched[NBUCKET] = true;
    }
    g_dirtyFiles.clear();
    auto byWritten = [](uint32_t a, uint32_t b) {
        if (g_files[a].io.w != g_files[b].io.w) return g_files[a].io.w > g_files[b].io.w;
        return a < b;
    };
    for (int s = 0; s <= NBUCKET; ++s) {
        if (!touched[s]) continue;
        auto& v = g_topFiles[s];
        if (v.size() > (size_t)TOPN) {
            std::partial_sort(v.begin(), v.begin() + TOPN, v.end(), byWritten);
            for (size_t i = TOPN; i < v.size(); ++i) {
                if (s == NBUCKET) g_files[v[i]].inTopAll = false;
                else g_files[v[i]].inTopBucket = false;
            }
            v.resize(TOPN);
        } else {
            std::sort(v.begin(), v.end(), byWritten);
        }
    }
}

// Must be called with g_lock held.
static std::wstring WriterName(const Agg* a) {
    if (a->isGroup) return a->name;
    return a->name + L" (" + std::to_wstring(static_cast<const ProcEntry*>(a)->pid) + L")";
}

static std::wstring g_selLabel;
static int g_selProcRow = -1;

// Builds the row data of all three lists. Must be called with g_lock held.
static void BuildViews() {
    const int scope = g_selBucket < 0 ? NBUCKET : g_selBucket;

    // ---- Drives ----
    auto topWriterCell = [](int s) -> std::wstring {
        Agg* a = g_groupByName ? (Agg*)g_topGroup[s] : (Agg*)g_topProc[s];
        if (!a) return L"-";
        uint64_t w = s == NBUCKET ? a->tot.w : a->drv[s].w;
        return WriterName(a) + L" \x2014 " + FmtBytes((double)w);
    };
    auto topFileCell = [](int s) -> std::wstring {
        if (g_topFiles[s].empty()) return L"-";
        const FileEntry& f = g_files[g_topFiles[s][0]];
        return FmtBytes((double)f.io.w) + L" \x2014 " + f.path;
    };
    g_driveRows.clear();
    g_driveRowBucket.clear();
    {
        double rr = 0, wr = 0;
        uint64_t tr = 0, tw = 0;
        for (auto& d : g_drives) {
            rr += d.rr; wr += d.wr;
            tr += g_driveTotals[d.bucket].totR; tw += g_driveTotals[d.bucket].totW;
        }
        g_driveRows.push_back({L"All drives", L"", L"", FmtRate(rr), FmtRate(wr), FmtBytes((double)tr), FmtBytes((double)tw),
                               topWriterCell(NBUCKET), topFileCell(NBUCKET)});
        g_driveRowBucket.push_back(-1);
        for (auto& d : g_drives) {
            const DriveTotals& t = g_driveTotals[d.bucket];
            g_driveRows.push_back({BucketName(d.bucket), d.label, d.type, FmtRate(d.rr), FmtRate(d.wr),
                                   FmtBytes((double)t.totR), FmtBytes((double)t.totW),
                                   topWriterCell(d.bucket), topFileCell(d.bucket)});
            g_driveRowBucket.push_back(d.bucket);
        }
        if (g_bucketUsed[OTHER] || g_selBucket == OTHER) {
            g_driveRows.push_back({BucketName(OTHER), L"network, unmapped or unresolved files", L"", L"-", L"-", L"-", L"-",
                                   topWriterCell(OTHER), topFileCell(OTHER)});
            g_driveRowBucket.push_back(OTHER);
        }
    }
    if (std::find(g_driveRowBucket.begin(), g_driveRowBucket.end(), g_selBucket) == g_driveRowBucket.end()) {
        g_selBucket = -1;
        g_selProc = nullptr;
        BuildViews();
        return;
    }

    // ---- Processes / groups ----
    if (g_groupByName) {
        for (GroupEntry* g : g_groups) g->members = g->running = 0;
        for (ProcEntry* p : g_procs)
            if (p->group) { p->group->members++; if (p->alive) p->group->running++; }
    }
    g_procRowData.clear();
    auto addRow = [&](Agg* a, DWORD id, int running) {
        ProcRow r = {a, 0, 0, 0, 0, id, running};
        if (scope == NBUCKET) { r.tr = a->tot.r; r.tw = a->tot.w; r.rr = a->rrAll; r.wr = a->wrAll; }
        else { r.tr = a->drv[scope].r; r.tw = a->drv[scope].w; r.rr = a->rr[scope]; r.wr = a->wr[scope]; }
        if (r.tr || r.tw) g_procRowData.push_back(r);
    };
    if (g_groupByName) for (GroupEntry* g : g_groups) addRow(g, (DWORD)g->members, g->running);
    else for (ProcEntry* p : g_procs) addRow(p, p->pid, p->alive ? 1 : 0);

    if (g_selProc && (g_selProc->isGroup != g_groupByName ||
                      std::none_of(g_procRowData.begin(), g_procRowData.end(), [](const ProcRow& r) { return r.a == g_selProc; })))
        g_selProc = nullptr;

    std::sort(g_procRowData.begin(), g_procRowData.end(), [](const ProcRow& x, const ProcRow& y) {
        int c = 0;
        auto cmp = [](auto a, auto b) { return a < b ? -1 : (a > b ? 1 : 0); };
        switch (g_sortCol) {
        case 0: c = _wcsicmp(x.a->name.c_str(), y.a->name.c_str()); break;
        case 1: c = cmp(x.idOrCount, y.idOrCount); break;
        case 2: c = cmp(x.rr, y.rr); break;
        case 3: c = cmp(x.wr, y.wr); break;
        case 4: c = cmp(x.tr, y.tr); break;
        case 5: c = cmp(x.tw, y.tw); break;
        case 6: c = cmp(x.running, y.running); break;
        default: {
            int k = (g_sortCol - PROC_FIXED_COLS) / 2;
            bool rd = (g_sortCol - PROC_FIXED_COLS) % 2 == 0;
            if (k < (int)g_procDriveCols.size()) {
                int bk = g_procDriveCols[k];
                c = rd ? cmp(x.a->drv[bk].r, y.a->drv[bk].r) : cmp(x.a->drv[bk].w, y.a->drv[bk].w);
            }
        }
        }
        if (c == 0) return x.a < y.a;   // deterministic order, rows don't jump around
        return g_sortDesc ? c > 0 : c < 0;
    });
    g_selProcRow = -1;
    for (size_t i = 0; i < g_procRowData.size(); ++i)
        if (g_procRowData[i].a == g_selProc) { g_selProcRow = (int)i; break; }
    g_selLabel = g_selProc ? AggLabel(g_selProc) : std::wstring();

    // ---- Files ----
    std::vector<std::pair<uint32_t, IoCount>> top;
    if (g_selProc) {
        for (auto& kv : g_selProc->files)
            if (kv.second.w && (scope == NBUCKET || g_files[kv.first].bucket == scope)) top.push_back(kv);
        auto byWritten = [](const std::pair<uint32_t, IoCount>& a, const std::pair<uint32_t, IoCount>& b) {
            if (a.second.w != b.second.w) return a.second.w > b.second.w;
            return a.first < b.first;
        };
        if (top.size() > (size_t)TOPN) {
            std::partial_sort(top.begin(), top.begin() + TOPN, top.end(), byWritten);
            top.resize(TOPN);
        } else {
            std::sort(top.begin(), top.end(), byWritten);
        }
    } else {
        for (uint32_t idx : g_topFiles[scope]) top.emplace_back(idx, g_files[idx].io);
    }
    g_fileRows.clear();
    for (size_t i = 0; i < top.size(); ++i) {
        const FileEntry& f = g_files[top[i].first];
        std::wstring writer = L"-";
        if (g_groupByName && f.topGroup) writer = WriterName(f.topGroup) + L" \x2014 " + FmtBytes((double)f.topGroupW);
        else if (!g_groupByName && f.topProc) writer = WriterName(f.topProc) + L" \x2014 " + FmtBytes((double)f.topProcW);
        g_fileRows.push_back({std::to_wstring(i + 1), FmtBytes((double)top[i].second.w), FmtBytes((double)top[i].second.r),
                              writer, f.path});
    }
}

static void UpdateLabels() {
    std::wstring scope = BucketName(g_selBucket);
    std::wstring what = g_groupByName ? L"Processes grouped by name" : L"Processes";
    SetWindowTextW(g_lblProcs, (what + L" \x2014 file I/O issued by processes on " + scope +
                                L"   (click a column header to sort, select a row to see its files)").c_str());
    std::wstring f = L"Top " + std::to_wstring(TOPN) + L" most written files \x2014 " + scope;
    if (g_selProc) f += L" \x2014 " + g_selLabel;
    SetWindowTextW(g_lblFiles, f.c_str());
}

// Rebuilds the lists from current data. Never call with g_lock held
// (list views call back into OnGetDispInfo, which takes the lock).
static void RefreshView() {
    SyncProcColumns();
    UpdateSortArrows();
    AcquireSRWLockExclusive(&g_lock);
    BuildViews();
    ReleaseSRWLockExclusive(&g_lock);
    SetRows(g_lvDrives, g_driveRows.size());
    SetRows(g_lvProcs, g_procRowData.size());
    SetRows(g_lvFiles, g_fileRows.size());
    int selDriveRow = (int)(std::find(g_driveRowBucket.begin(), g_driveRowBucket.end(), g_selBucket) - g_driveRowBucket.begin());
    SelectRow(g_lvDrives, selDriveRow);
    SelectRow(g_lvProcs, g_selProcRow);
    UpdateLabels();
}

static void Tick() {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double dt = (double)(now.QuadPart - g_lastTick.QuadPart) / (double)g_qpf.QuadPart;
    if (dt <= 0) dt = 1;
    g_lastTick = now;

    if (++g_tickCount % 5 == 0) RefreshDrives();
    SampleDrives(false);

    AcquireSRWLockExclusive(&g_lock);
    UpdateRates(dt);
    UpdateTopFiles();
    size_t fileCount = g_files.size(), procCount = g_procs.size(), groupCount = g_groups.size();
    ReleaseSRWLockExclusive(&g_lock);

    // Hidden in the tray: only keep the statistics up to date, skip building the lists.
    if (IsWindowVisible(g_hwnd) && !IsIconic(g_hwnd)) RefreshView();

    std::wstring elapsed = FmtElapsed(GetTickCount64() - g_monitorStart);
    std::wstring mon = (g_resetDone ? L"  Since reset: " : L"  Monitoring for: ") + elapsed;
    SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)mon.c_str());
    wchar_t st[300];
    swprintf(st, 300, L"  ETW events: %llu    Lost: %llu    Files tracked: %zu    Processes with I/O: %zu (%zu names)    Paging I/O %ls",
             (unsigned long long)g_eventCount.load(), (unsigned long long)QueryLostEvents(), fileCount, procCount, groupCount,
             g_countPaging.load() ? L"included" : L"excluded");
    SendMessageW(g_status, SB_SETTEXTW, 1, (LPARAM)st);

    double allR = 0, allW = 0;
    for (auto& d : g_drives) { allR += d.rr; allW += d.wr; }
    TraySetTip(L"DiskMon\nRead: " + FmtRate(allR) + L"   Write: " + FmtRate(allW) + L"\nMonitoring: " + elapsed);
}

static void ZeroAgg(Agg* a) {
    for (int b = 0; b < NBUCKET; ++b) { a->drv[b] = IoCount(); a->prev[b] = IoCount(); a->rr[b] = a->wr[b] = 0; }
    a->tot = IoCount();
    a->rrAll = a->wrAll = 0;
    a->files.clear();
    a->dirty = false;
    a->listed = false;
}

static void ResetCounters() {
    // Drop list rows first: they point at objects that may be deleted below.
    g_procRowData.clear();
    SetRows(g_lvProcs, 0);
    g_selProc = nullptr;

    AcquireSRWLockExclusive(&g_lock);
    for (ProcEntry* p : g_procs) {
        ZeroAgg(p);
        if (!p->alive) {   // exited processes disappear completely
            auto it = g_pidMap.find(p->pid);
            if (it != g_pidMap.end() && it->second == p) g_pidMap.erase(it);
            delete p;
        }
    }
    g_procs.clear();
    for (GroupEntry* g : g_groups) ZeroAgg(g);
    g_groups.clear();
    for (auto& f : g_files) {
        f.io = IoCount();
        f.dirty = f.inTopBucket = f.inTopAll = false;
        f.topProc = nullptr; f.topProcW = 0;
        f.topGroup = nullptr; f.topGroupW = 0;
    }
    g_dirtyAggs.clear();
    g_dirtyFiles.clear();
    g_rateAggs.clear();
    for (int s = 0; s <= NBUCKET; ++s) { g_topFiles[s].clear(); g_topProc[s] = nullptr; g_topGroup[s] = nullptr; }
    for (auto& u : g_bucketUsed) u = false;
    ReleaseSRWLockExclusive(&g_lock);

    for (auto& t : g_driveTotals) t = DriveTotals();
    SampleDrives(true);
    g_monitorStart = GetTickCount64();
    g_resetDone = true;
}

static void SetPidHeader() {
    LVCOLUMNW c = {};
    c.mask = LVCF_TEXT;
    c.pszText = (LPWSTR)(g_groupByName ? L"Processes" : L"PID");
    SendMessageW(g_lvProcs, LVM_SETCOLUMNW, 1, (LPARAM)&c);
}

static void ProcCellText(const ProcRow& r, int col, wchar_t* out, int cch) {
    std::wstring s;
    switch (col) {
    case 0:
        AcquireSRWLockShared(&g_lock);
        s = r.a->name;
        ReleaseSRWLockShared(&g_lock);
        break;
    case 1: s = std::to_wstring(r.idOrCount); break;
    case 2: s = FmtRate(r.rr); break;
    case 3: s = FmtRate(r.wr); break;
    case 4: s = FmtBytes((double)r.tr); break;
    case 5: s = FmtBytes((double)r.tw); break;
    case 6:
        if (!r.a->isGroup) s = r.running ? L"Running" : L"Exited";
        else s = r.running ? L"Running (" + std::to_wstring(r.running) + L")" : std::wstring(L"Exited");
        break;
    default: {
        int k = (col - PROC_FIXED_COLS) / 2;
        if (k >= (int)g_procDriveCols.size()) break;
        int bk = g_procDriveCols[k];
        AcquireSRWLockShared(&g_lock);
        uint64_t v = (col - PROC_FIXED_COLS) % 2 == 0 ? r.a->drv[bk].r : r.a->drv[bk].w;
        ReleaseSRWLockShared(&g_lock);
        s = v ? FmtBytes((double)v) : L"-";
    }
    }
    lstrcpynW(out, s.c_str(), cch);
}

static void OnGetDispInfo(NMLVDISPINFOW* di) {
    if (!(di->item.mask & LVIF_TEXT) || !di->item.pszText || di->item.cchTextMax <= 0) return;
    int i = di->item.iItem, c = di->item.iSubItem;
    if (i < 0 || c < 0) return;
    if (di->hdr.idFrom == IDC_PROCS) {
        if ((size_t)i < g_procRowData.size()) ProcCellText(g_procRowData[i], c, di->item.pszText, di->item.cchTextMax);
        return;
    }
    const std::vector<Row>* rows = di->hdr.idFrom == IDC_DRIVES ? &g_driveRows
                                 : di->hdr.idFrom == IDC_FILES  ? &g_fileRows : nullptr;
    if (!rows || (size_t)i >= rows->size() || (size_t)c >= (*rows)[i].size()) return;
    lstrcpynW(di->item.pszText, (*rows)[i][c].c_str(), di->item.cchTextMax);
}

// ---- File list context menu ----------------------------------------------------

// Turns a file list path into one Explorer understands. Returns an empty string for
// paths that cannot be opened (unresolved files, unknown devices).
static std::wstring ExplorerPath(const std::wstring& p) {
    if (p.size() >= 3 && iswalpha(p[0]) && p[1] == L':' && p[2] == L'\\') return p;
    static const wchar_t kMup[] = L"\\device\\mup\\";
    const size_t n = wcslen(kMup);
    if (p.size() > n && ToLower(p.substr(0, n)) == kMup) return L"\\\\" + p.substr(n);   // network share
    return std::wstring();
}

static void CopyToClipboard(HWND hwnd, const std::wstring& s) {
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (s.size() + 1) * sizeof(wchar_t);
    if (HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes)) {
        memcpy(GlobalLock(h), s.c_str(), bytes);
        GlobalUnlock(h);
        if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
    }
    CloseClipboard();
}

// Opens the file's folder in Explorer with the file selected. If the file no longer
// exists, opens the nearest folder above it that still does.
static void OpenInExplorer(HWND hwnd, const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) {
        if (PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(path.c_str())) {
            HRESULT hr = SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0);
            ILFree(pidl);
            if (SUCCEEDED(hr)) return;
        }
        std::wstring args = L"/select,\"" + path + L"\"";
        ShellExecuteW(hwnd, nullptr, L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        return;
    }
    std::wstring dir = path;
    for (;;) {
        size_t cut = dir.find_last_of(L'\\');
        if (cut == std::wstring::npos || cut < 2) break;
        dir.resize(cut);
        std::wstring probe = dir.size() == 2 ? dir + L"\\" : dir;   // "C:" -> "C:\"
        DWORD a = GetFileAttributesW(probe.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) {
            ShellExecuteW(hwnd, L"open", probe.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return;
        }
    }
    MessageBoxW(hwnd, (L"The file and its folder no longer exist:\n\n" + path).c_str(), L"DiskMon",
                MB_OK | MB_ICONINFORMATION);
}

// Finds the row a context menu was opened on and where to show the menu.
// lp is the WM_CONTEXTMENU position: screen coordinates, or -1 when opened from the keyboard.
static int ContextMenuRow(HWND lv, LPARAM lp, POINT* pt) {
    int sel = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    *pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
    if (lp != -1) {
        LVHITTESTINFO ht = {};
        ht.pt = *pt;
        ScreenToClient(lv, &ht.pt);
        return ListView_HitTest(lv, &ht);
    }
    if (sel >= 0) {
        RECT rc;
        ListView_GetItemRect(lv, sel, &rc, LVIR_LABEL);
        *pt = {rc.left, rc.bottom};
        ClientToScreen(lv, pt);
    }
    return sel;
}

// Shows the "Open folder / Copy path" menu for a path. 'path' is what is displayed;
// it may be an NT path that Explorer cannot open, in which case opening is disabled.
// Takes 'path' by value: the timer keeps rebuilding the lists while the menu is open.
static void ShowPathMenu(HWND hwnd, POINT pt, std::wstring path, const wchar_t* copyLabel) {
    const std::wstring exPath = ExplorerPath(path);
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING | (exPath.empty() ? MF_GRAYED : 0), IDM_OPENFOLDER, L"&Open folder in Explorer");
    AppendMenuW(m, MF_STRING | (path.empty() ? MF_GRAYED : 0), IDM_COPYPATH, copyLabel);
    SetMenuDefaultItem(m, IDM_OPENFOLDER, FALSE);
    int cmd = TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(m);
    if (cmd == IDM_OPENFOLDER) OpenInExplorer(hwnd, exPath);
    else if (cmd == IDM_COPYPATH) CopyToClipboard(hwnd, exPath.empty() ? path : exPath);
}

static void ShowFileMenu(HWND hwnd, LPARAM lp) {
    POINT pt;
    int sel = ContextMenuRow(g_lvFiles, lp, &pt);
    if (sel < 0 || (size_t)sel >= g_fileRows.size()) return;
    ShowPathMenu(hwnd, pt, g_fileRows[sel][4], L"&Copy path");
}

// Executable path of a process list row. Groups use the path of their first member
// whose path is known.
static std::wstring RowImagePath(Agg* a) {
    if (!a->image.empty() || a->isGroup) return a->image;
    // Not looked up yet (first I/O happened within the last second): try now.
    ProcEntry* p = static_cast<ProcEntry*>(a);
    AcquireSRWLockShared(&g_lock);
    bool alive = p->alive;
    DWORD pid = p->pid;
    ReleaseSRWLockShared(&g_lock);
    return alive ? QueryImagePath(pid) : std::wstring();
}

static void ShowProcMenu(HWND hwnd, LPARAM lp) {
    POINT pt;
    int sel = ContextMenuRow(g_lvProcs, lp, &pt);
    if (sel < 0 || (size_t)sel >= g_procRowData.size()) return;
    ShowPathMenu(hwnd, pt, RowImagePath(g_procRowData[sel].a), L"&Copy executable path");
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (g_msgTaskbarCreated && msg == g_msgTaskbarCreated) {   // Explorer restarted
        TrayAdd();
        return 0;
    }
    switch (msg) {
    case WM_TRAY:
        switch (LOWORD(lp)) {
        case WM_LBUTTONUP:
        case WM_LBUTTONDBLCLK:
            ShowFromTray();
            break;
        case WM_RBUTTONUP:
        case WM_CONTEXTMENU:
            ShowTrayMenu();
            break;
        }
        return 0;
    case WM_SHOWME:
        ShowFromTray();
        return 0;
    case WM_AUTOSTART_STATE:
        g_autostart = wp != 0;
        UpdateMenuChecks();
        return 0;
    case WM_CREATE: {
        g_hwnd = hwnd;
        g_chkPaging = CreateWindowExW(0, L"BUTTON", L"Count paging I/O (cache flushes, memory-mapped files)",
                                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 10, 10, hwnd, (HMENU)IDC_PAGING, g_inst, nullptr);
        SendMessageW(g_chkPaging, WM_SETFONT, (WPARAM)g_font, TRUE);
        g_chkGroup = CreateWindowExW(0, L"BUTTON", L"Group processes by name",
                                     WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 10, 10, hwnd, (HMENU)IDC_GROUP, g_inst, nullptr);
        SendMessageW(g_chkGroup, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_chkGroup, BM_SETCHECK, g_groupByName ? BST_CHECKED : BST_UNCHECKED, 0);
        g_btnReset = CreateWindowExW(0, L"BUTTON", L"Reset counters", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     0, 0, 10, 10, hwnd, (HMENU)IDC_RESET, g_inst, nullptr);
        SendMessageW(g_btnReset, WM_SETFONT, (WPARAM)g_font, TRUE);
        g_lblDrives = MakeLabel(hwnd, IDC_LBL1, L"Drives \x2014 physical disk I/O (performance counters). Select a drive to filter the lists below.");
        g_lblProcs = MakeLabel(hwnd, IDC_LBL2, L"");
        g_lblFiles = MakeLabel(hwnd, IDC_LBL3, L"");
        g_lvDrives = MakeList(hwnd, IDC_DRIVES);
        g_lvProcs = MakeList(hwnd, IDC_PROCS);
        g_lvFiles = MakeList(hwnd, IDC_FILES);
        AddColumns(g_lvDrives, {{L"Drive", 110}, {L"Label", 110}, {L"Type", 110}, {L"Read/s", 95}, {L"Write/s", 95},
                                {L"Total read", 95}, {L"Total written", 95}, {L"Top writer process", 230},
                                {L"Most written file", 500}}, {3, 4, 5, 6});
        AddColumns(g_lvProcs, {{L"Process", 220}, {L"PID", 70}, {L"Read/s", 110}, {L"Write/s", 110},
                               {L"Total read", 110}, {L"Total written", 110}, {L"Status", 95}}, {1, 2, 3, 4, 5});
        SetPidHeader();
        AddColumns(g_lvFiles, {{L"#", 35}, {L"Written", 95}, {L"Read", 95}, {L"Top writer process", 250},
                               {L"File", 650}}, {0, 1, 2});
        g_status = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                   0, 0, 0, 0, hwnd, (HMENU)IDC_STATUS, g_inst, nullptr);
        SendMessageW(g_status, WM_SETFONT, (WPARAM)g_font, TRUE);
        UpdateLabels();
        // We run elevated: let Explorer's (non-elevated) messages through UIPI.
        g_msgTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
        ChangeWindowMessageFilterEx(hwnd, g_msgTaskbarCreated, MSGFLT_ALLOW, nullptr);
        ChangeWindowMessageFilterEx(hwnd, WM_TRAY, MSGFLT_ALLOW, nullptr);
        TrayAdd();
        UpdateMenuChecks();
        SetTimer(hwnd, TIMER_ID, 1000, nullptr);
        return 0;
    }
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED) { ShowWindow(hwnd, SW_HIDE); return 0; }   // minimize to tray
        Layout();
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = S(700);
        mm->ptMinTrackSize.y = S(560);
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_ID) Tick();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_PAGING && HIWORD(wp) == BN_CLICKED) {
            g_countPaging = SendMessageW(g_chkPaging, BM_GETCHECK, 0, 0) == BST_CHECKED;
            return 0;
        }
        if (LOWORD(wp) == IDC_GROUP && HIWORD(wp) == BN_CLICKED) {
            g_groupByName = SendMessageW(g_chkGroup, BM_GETCHECK, 0, 0) == BST_CHECKED;
            RegSetDword(L"GroupByName", g_groupByName ? 1 : 0);
            g_selProc = nullptr;
            SetPidHeader();
            RefreshView();
            return 0;
        }
        switch (LOWORD(wp)) {
        case IDC_RESET:
        case IDM_RESET:
            ResetCounters();
            RefreshView();
            break;
        case IDM_TOTRAY:
            ShowWindow(hwnd, SW_HIDE);
            break;
        case IDM_SHOW:
            ShowFromTray();
            break;
        case IDM_EXIT:
            DestroyWindow(hwnd);
            break;
        case IDM_AUTOSTART:
            ToggleAutostart();
            break;
        case IDM_STARTMIN:
            g_startMinimized = !g_startMinimized;
            RegSetDword(L"StartMinimized", g_startMinimized ? 1 : 0);
            UpdateMenuChecks();
            break;
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR* h = (NMHDR*)lp;
        if (h->code == LVN_GETDISPINFOW) { OnGetDispInfo((NMLVDISPINFOW*)lp); return 0; }
        if (h->code == LVN_COLUMNCLICK && h->idFrom == IDC_PROCS) {
            int col = ((NMLISTVIEW*)lp)->iSubItem;
            if (col == g_sortCol) g_sortDesc = !g_sortDesc;
            else { g_sortCol = col; g_sortDesc = col >= 1; }
            RefreshView();
            return 0;
        }
        if (h->code == LVN_ITEMCHANGED && !g_updating) {
            NMLISTVIEW* nm = (NMLISTVIEW*)lp;
            if (!((nm->uChanged & LVIF_STATE) && ((nm->uNewState ^ nm->uOldState) & LVIS_SELECTED))) return 0;
            if (h->idFrom == IDC_DRIVES) {
                int sel = ListView_GetNextItem(g_lvDrives, -1, LVNI_SELECTED);
                if (sel < 0) return 0;   // keep last drive scope when clicking empty space
                int b = (size_t)sel < g_driveRowBucket.size() ? g_driveRowBucket[sel] : -1;
                if (b != g_selBucket) { g_selBucket = b; g_selProc = nullptr; RefreshView(); }
            } else if (h->idFrom == IDC_PROCS) {
                int sel = ListView_GetNextItem(g_lvProcs, -1, LVNI_SELECTED);
                Agg* p = (sel >= 0 && (size_t)sel < g_procRowData.size()) ? g_procRowData[sel].a : nullptr;
                if (p != g_selProc) { g_selProc = p; RefreshView(); }
            }
            return 0;
        }
        break;
    }
    case WM_CONTEXTMENU:
        if ((HWND)wp == g_lvFiles) { ShowFileMenu(hwnd, lp); return 0; }
        if ((HWND)wp == g_lvProcs) { ShowProcMenu(hwnd, lp); return 0; }
        break;
    case WM_ENDSESSION:
        if (wp) { Shell_NotifyIconW(NIM_DELETE, &g_nid); StopTracing(); }
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_ID);
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static BOOL WINAPI ConsoleCtrl(DWORD) { StopTracing(); return FALSE; }

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    g_inst = inst;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);   // for SHOpenFolderAndSelectItems
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    QueryPerformanceFrequency(&g_qpf);
    QueryPerformanceCounter(&g_lastTick);

    HDC hdc = GetDC(nullptr);
    g_dpi = GetDeviceCaps(hdc, LOGPIXELSY);
    ReleaseDC(nullptr, hdc);
    NONCLIENTMETRICSW ncm = {};
    ncm.cbSize = sizeof(ncm);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);

    // Single instance: a second copy would take over the kernel trace session.
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Global\\DiskMonSingleInstance");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(kWndClass, nullptr);
        if (other) PostMessageW(other, WM_SHOWME, 0, 0);
        return 0;
    }

    g_startMinimized = RegGetDword(L"StartMinimized", 0) != 0;
    g_groupByName = RegGetDword(L"GroupByName", 0) != 0;
    g_monitorStart = GetTickCount64();
    g_iconBig = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                  GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR);
    g_iconSmall = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                    GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR);
    if (!g_iconBig) g_iconBig = LoadIconW(nullptr, (LPCWSTR)IDI_APPLICATION);
    if (!g_iconSmall) g_iconSmall = g_iconBig;

    SnapshotProcesses();
    RefreshDrives();

    ULONG st = StartTracing();
    if (st != ERROR_SUCCESS) {
        wchar_t msg[512];
        swprintf(msg, 512,
                 L"Could not start the kernel trace session (error %lu).\n\n%ls"
                 L"Per-process and per-file statistics will not be available; drive speeds still work.",
                 st, st == ERROR_ACCESS_DENIED ? L"DiskMon must be run as administrator.\n\n" : L"");
        MessageBoxW(nullptr, msg, L"DiskMon", MB_ICONWARNING);
    }
    SetConsoleCtrlHandler(ConsoleCtrl, TRUE);

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = kWndClass;
    wc.hIcon = g_iconBig;
    wc.hIconSm = g_iconSmall;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"DiskMon \x2014 Disk I/O Monitor", WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT, S(1100), S(860), nullptr, BuildMainMenu(), inst, nullptr);
    ChangeWindowMessageFilterEx(hwnd, WM_SHOWME, MSGFLT_ALLOW, nullptr);
    if (g_startMinimized) {
        ShowWindow(hwnd, SW_HIDE);   // consumes the "first ShowWindow" startup flag; window lives in the tray
    } else {
        ShowWindow(hwnd, show == SW_HIDE ? SW_SHOWNORMAL : show);
        UpdateWindow(hwnd);
    }
    HANDLE at = CreateThread(nullptr, 0, AutostartCheckThread, hwnd, 0, nullptr);
    if (at) CloseHandle(at);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    StopTracing();
    return 0;
}
