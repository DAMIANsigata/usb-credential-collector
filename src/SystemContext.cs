using System;
using System.Runtime.InteropServices;

namespace Colector
{
    // SYSTEM impersonation through the lsass.exe token (requires administrator rights)
    public class SysCtx : IDisposable
    {
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, int acc, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr tok, int acc, IntPtr sa, int impLevel, int tokType, out IntPtr dup);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetThreadToken(IntPtr thread, IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool disall, ref TOKEN_PRIVILEGES np, int len, IntPtr prev, IntPtr rlen);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int acc, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attr; }

        IntPtr dupToken = IntPtr.Zero;
        public string Error = "";

        public SysCtx()
        {
            try
            {
                // enable SeDebugPrivilege
                IntPtr hTok;
                if (OpenProcessToken(GetCurrentProcess(), 0x28, out hTok))
                {
                    long luid;
                    if (LookupPrivilegeValue(null, "SeDebugPrivilege", out luid))
                    {
                        var tp = new TOKEN_PRIVILEGES(); tp.Count = 1; tp.Luid = luid; tp.Attr = 2;
                        AdjustTokenPrivileges(hTok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                    }
                    CloseHandle(hTok);
                }
                int lsass = 0;
                foreach (var p in System.Diagnostics.Process.GetProcessesByName("lsass"))
                { lsass = p.Id; break; }
                if (lsass == 0) { Error = "lsass inexistent"; return; }
                IntPtr hProc = OpenProcess(0x1000, false, lsass);   // PROCESS_QUERY_LIMITED_INFORMATION
                if (hProc == IntPtr.Zero) { Error = "OpenProcess lsass: " + Marshal.GetLastWin32Error(); return; }
                IntPtr hLsassTok;
                if (!OpenProcessToken(hProc, 0x0002, out hLsassTok)) { Error = "OpenProcessToken: " + Marshal.GetLastWin32Error(); CloseHandle(hProc); return; }
                if (!DuplicateTokenEx(hLsassTok, 0x02000000, IntPtr.Zero, 2, 2, out dupToken))
                { Error = "DuplicateTokenEx: " + Marshal.GetLastWin32Error(); CloseHandle(hLsassTok); CloseHandle(hProc); return; }
                CloseHandle(hLsassTok); CloseHandle(hProc);
            }
            catch (Exception e) { Error = e.Message; }
        }

        public bool Impersonate()
        {
            if (dupToken == IntPtr.Zero) return false;
            if (!SetThreadToken(IntPtr.Zero, dupToken)) { Error = "SetThreadToken: " + Marshal.GetLastWin32Error(); return false; }
            return true;
        }
        public void Revert() { SetThreadToken(IntPtr.Zero, IntPtr.Zero); }
        public void Dispose() { Revert(); if (dupToken != IntPtr.Zero) CloseHandle(dupToken); }
    }
}
