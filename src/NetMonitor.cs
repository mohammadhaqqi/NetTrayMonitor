// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace NetTrayMonitor
{
    /// <summary>pid → program path cache.</summary>
    internal sealed class ProcInfo
    {
        public int Pid;
        public string Name;
        public string Path;   // null for System / protected processes
        public string Key { get { return Path ?? ("#" + Name); } }
    }

    /// <summary>One row in the window: a program (all its processes together).</summary>
    internal sealed class AppStat
    {
        public string Key, Name, Path, Description;
        public bool IsSystem;
        public int ProcessCount;
        public long RecvTotal, SentTotal;
        public DateTime LastActive = DateTime.MinValue;
        internal long RecvCur, SentCur, RecvPrev, SentPrev;
        internal double CurSec, PrevSec;

        public double RecvRate { get { double t = CurSec + PrevSec; return t > 0 ? (RecvCur + RecvPrev) / t : 0; } }
        public double SentRate { get { double t = CurSec + PrevSec; return t > 0 ? (SentCur + SentPrev) / t : 0; } }
    }

    internal sealed class NetMonitor
    {
        readonly object sync = new object();
        Dictionary<int, long[]> pending = new Dictionary<int, long[]>();
        long eventCount;

        readonly Dictionary<int, ProcInfo> procs = new Dictionary<int, ProcInfo>();
        public readonly Dictionary<string, AppStat> Apps = new Dictionary<string, AppStat>(StringComparer.OrdinalIgnoreCase);

        public double RecvRate { get; private set; }
        public double SentRate { get; private set; }
        public long RecvTotal { get; private set; }
        public long SentTotal { get; private set; }
        public long EventCount { get { return Interlocked.Read(ref eventCount); } }

        public bool Demo;
        readonly Random rnd = new Random();
        int[] demoPids;

        readonly Stopwatch clock = Stopwatch.StartNew();
        double lastT, prevDt;
        long recvCur, sentCur, recvPrev, sentPrev;
        int tickNo;

        /// <summary>Called from the ETW thread for every packet.</summary>
        public void Add(int pid, int size, bool received)
        {
            Interlocked.Increment(ref eventCount);
            lock (sync)
            {
                long[] a;
                if (!pending.TryGetValue(pid, out a)) { a = new long[2]; pending[pid] = a; }
                a[received ? 0 : 1] += size;
            }
        }

        /// <summary>Called once a second on the UI thread.</summary>
        public void Tick()
        {
            if (Demo) InjectDemoTraffic();
            if (tickNo % 3 == 0) ScanProcesses();
            tickNo++;

            double now = clock.Elapsed.TotalSeconds;
            double dt = now - lastT;
            lastT = now;
            if (dt <= 0.05) dt = 1;

            Dictionary<int, long[]> batch;
            lock (sync) { batch = pending; pending = new Dictionary<int, long[]>(); }

            foreach (var a in Apps.Values)
            {
                a.RecvPrev = a.RecvCur; a.SentPrev = a.SentCur; a.PrevSec = a.CurSec;
                a.RecvCur = 0; a.SentCur = 0; a.CurSec = dt;
            }

            long r = 0, s = 0;
            foreach (var kv in batch)
            {
                AppStat app = GetApp(GetProc(kv.Key));
                if (app.CurSec == 0) app.CurSec = dt;
                app.RecvCur += kv.Value[0];
                app.SentCur += kv.Value[1];
                app.RecvTotal += kv.Value[0];
                app.SentTotal += kv.Value[1];
                app.LastActive = DateTime.Now;
                r += kv.Value[0];
                s += kv.Value[1];
            }

            recvPrev = recvCur; sentPrev = sentCur;
            recvCur = r; sentCur = s;
            double span = dt + prevDt;
            prevDt = dt;
            RecvRate = span > 0 ? (recvCur + recvPrev) / span : 0;
            SentRate = span > 0 ? (sentCur + sentPrev) / span : 0;
            RecvTotal += r;
            SentTotal += s;
        }

        /// <summary>Refreshes the list of running programs (so blocked programs show up too).</summary>
        public void ScanProcesses()
        {
            var alive = new HashSet<int>();
            Process[] all;
            try { all = Process.GetProcesses(); } catch { return; }
            foreach (var a in Apps.Values) a.ProcessCount = 0;
            foreach (Process p in all)
            {
                try
                {
                    int pid = p.Id;
                    alive.Add(pid);
                    ProcInfo pi;
                    if (!procs.TryGetValue(pid, out pi)) pi = GetProc(pid, p.ProcessName);
                    GetApp(pi).ProcessCount++;
                }
                catch { }
                finally { p.Dispose(); }
            }
            var dead = new List<int>();
            foreach (int pid in procs.Keys) if (!alive.Contains(pid)) dead.Add(pid);
            foreach (int pid in dead) procs.Remove(pid);

            // forget programs that are gone and never used the network
            var gone = new List<string>();
            foreach (var a in Apps.Values)
                if (a.ProcessCount == 0 && a.RecvTotal == 0 && a.SentTotal == 0) gone.Add(a.Key);
            foreach (string k in gone) Apps.Remove(k);
        }

        ProcInfo GetProc(int pid, string knownName = null)
        {
            ProcInfo pi;
            if (procs.TryGetValue(pid, out pi)) return pi;
            pi = new ProcInfo { Pid = pid };
            if (pid == 4) pi.Name = "System";
            else if (pid <= 0) pi.Name = pid == 0 ? "System Idle" : "Unknown";
            else
            {
                string path = null;
                try { path = Native.GetProcessPath(pid); } catch { }
                if (string.IsNullOrEmpty(path) && Demo)
                {
                    try { using (var p = Process.GetProcessById(pid)) path = p.MainModule.FileName; } catch { }
                }
                if (!string.IsNullOrEmpty(path)) { pi.Path = path; pi.Name = System.IO.Path.GetFileName(path); }
                else if (knownName != null) pi.Name = knownName + ".exe";
                else
                {
                    try { using (var p = Process.GetProcessById(pid)) pi.Name = p.ProcessName + ".exe"; }
                    catch { pi.Name = "PID " + pid; }
                }
            }
            procs[pid] = pi;
            return pi;
        }

        AppStat GetApp(ProcInfo pi)
        {
            AppStat a;
            string key = pi.Key;
            if (Apps.TryGetValue(key, out a)) return a;
            a = new AppStat { Key = key, Name = pi.Name, Path = pi.Path, IsSystem = SysPaths.IsSystemFile(pi.Path) };
            if (pi.Path != null)
            {
                try
                {
                    string d = FileVersionInfo.GetVersionInfo(pi.Path).FileDescription;
                    if (!string.IsNullOrEmpty(d)) a.Description = d.Trim();
                }
                catch { }
            }
            Apps[key] = a;
            return a;
        }

        /// <summary>Makes sure a program from the allow-list appears even when it is not running.</summary>
        public AppStat EnsureApp(string path)
        {
            return GetApp(new ProcInfo { Pid = -1, Path = path, Name = System.IO.Path.GetFileName(path) });
        }

        void InjectDemoTraffic()
        {
            if (demoPids == null)
            {
                demoPids = Process.GetProcesses().Select(p => p.Id).Where(id => id > 4).Take(9).ToArray();
            }
            for (int i = 0; i < demoPids.Length; i++)
            {
                if (rnd.NextDouble() < 0.3) continue;
                double scale = Math.Pow(10, 2 + i % 5);
                Add(demoPids[i], (int)(rnd.NextDouble() * scale * 3), true);
                Add(demoPids[i], (int)(rnd.NextDouble() * scale), false);
            }
        }
    }

    internal static class Fmt
    {
        public static string Rate(double bytesPerSec)
        {
            if (bytesPerSec < 1024) return string.Format("{0:0} B/s", bytesPerSec);
            double kb = bytesPerSec / 1024;
            if (kb < 1000) return string.Format(kb < 10 ? "{0:0.0} KB/s" : "{0:0} KB/s", kb);
            double mb = kb / 1024;
            return string.Format(mb < 100 ? "{0:0.00} MB/s" : "{0:0.0} MB/s", mb);
        }

        public static string Mbps(double bytesPerSec)
        {
            return string.Format("{0:0.0} Mbps", bytesPerSec * 8 / 1000000.0);
        }

        public static string Bytes(long b)
        {
            if (b < 1024) return b + " B";
            double kb = b / 1024.0;
            if (kb < 1024) return string.Format("{0:0.0} KB", kb);
            double mb = kb / 1024;
            if (mb < 1024) return string.Format("{0:0.0} MB", mb);
            return string.Format("{0:0.00} GB", mb / 1024);
        }

        /// <summary>Very short form for the 16px tray icon: 0, 350K, 2.4M, 12M</summary>
        public static string Tiny(double bytesPerSec)
        {
            double kb = bytesPerSec / 1024;
            if (kb < 1) return "0";
            if (kb < 1000) return Math.Round(kb).ToString("0") + "K";
            double mb = kb / 1024;
            if (mb < 10) return mb.ToString("0.0") + "M";
            return Math.Round(mb).ToString("0") + "M";
        }
    }
}
