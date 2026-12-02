// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace NetTrayMonitor
{
    internal static class Native
    {
        // ---------- ETW (advapi32) ----------
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "StartTraceW")]
        public static extern int StartTrace(out ulong sessionHandle, string sessionName, IntPtr properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "ControlTraceW")]
        public static extern int ControlTrace(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

        [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "OpenTraceW")]
        public static extern ulong OpenTrace(IntPtr logfile);

        [DllImport("advapi32.dll")]
        public static extern int ProcessTrace(ulong[] handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

        [DllImport("advapi32.dll")]
        public static extern int CloseTrace(ulong traceHandle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void EventRecordCallback(IntPtr eventRecord);

        // ---------- Processes (kernel32) ----------
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint STILL_ACTIVE = 259;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "QueryFullProcessImageNameW")]
        public static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint exitCode);

        // ---------- Windows (user32) ----------
        public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        public const uint SWP_NOSIZE = 0x0001, SWP_NOMOVE = 0x0002, SWP_NOACTIVATE = 0x0010;

        [DllImport("user32.dll")]
        public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);

        [DllImport("user32.dll")]
        public static extern bool ReleaseCapture();

        [DllImport("user32.dll")]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern bool DestroyIcon(IntPtr hIcon);

        /// <summary>Full Win32 path of a process image, or null.</summary>
        public static string GetProcessPath(int pid)
        {
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero) return null;
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (QueryFullProcessImageName(h, 0, sb, ref size)) return sb.ToString(0, size);
                return null;
            }
            catch { return null; }
            finally { if (h != IntPtr.Zero) { try { CloseHandle(h); } catch { } } }
        }

        /// <summary>true = running, false = exited, null = unknown (access denied)</summary>
        public static bool? IsProcessAlive(int pid)
        {
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 87) return false;   // ERROR_INVALID_PARAMETER: no such process
                    return null;                    // access denied etc.
                }
                uint code;
                if (GetExitCodeProcess(h, out code)) return code == STILL_ACTIVE;
                return null;
            }
            catch { return null; }
            finally { if (h != IntPtr.Zero) { try { CloseHandle(h); } catch { } } }
        }
    }
}
