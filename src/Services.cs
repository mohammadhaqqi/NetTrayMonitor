// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security;
using System.Security.Principal;
using System.Text;

namespace NetTrayMonitor
{
    /// <summary>
    /// Version 1 blocked programs with permanent Windows Firewall rules. Version 2 never touches the
    /// firewall (it uses a temporary WFP session instead), so any old rules are removed at start-up
    /// to make sure the PC behaves normally when the program is closed.
    /// </summary>
    internal static class LegacyFirewallRules
    {
        const string RulePrefix = "NetTrayMonitor Block";

        /// <summary>Deletes old v1 rules. Returns the program paths that were unblocked.</summary>
        public static List<string> RemoveAll()
        {
            var removed = new List<string>();
            Type t = null;
            try { t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2"); } catch { }
            if (t == null) return removed;
            dynamic pol = Activator.CreateInstance(t);
            var names = new List<string>();
            foreach (dynamic r in pol.Rules)
            {
                string name = r.Name;
                if (name == null || !name.StartsWith(RulePrefix, StringComparison.Ordinal)) continue;
                names.Add(name);
                string app = r.ApplicationName;
                if (!string.IsNullOrEmpty(app) && !removed.Contains(app)) removed.Add(app);
            }
            foreach (string n in names) { try { pol.Rules.Remove(n); } catch { } }
            return removed;
        }
    }

    internal static class SysPaths
    {
        /// <summary>Programs that live in the Windows folder (svchost.exe and friends).</summary>
        public static bool IsSystemFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return !string.IsNullOrEmpty(win) && path.StartsWith(win, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>Start with Windows through Task Scheduler (runs elevated without a UAC prompt, also on battery).</summary>
    internal static class AutoStart
    {
        const string TaskName = "NetTrayMonitor";

        public static bool IsEnabled()
        {
            try { return Run("schtasks.exe", "/query /tn \"" + TaskName + "\"") == 0; }
            catch { return false; }
        }

        public static bool Enable(string exePath)
        {
            string user = WindowsIdentity.GetCurrent().Name;
            string xml =
"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
"  <RegistrationInfo><Description>NetTray Monitor - network speed in the taskbar</Description></RegistrationInfo>\r\n" +
"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + SecurityElement.Escape(user) + "</UserId></LogonTrigger></Triggers>\r\n" +
"  <Principals><Principal id=\"Author\"><UserId>" + SecurityElement.Escape(user) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
"  <Settings>\r\n" +
"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
"    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
"    <StartWhenAvailable>false</StartWhenAvailable>\r\n" +
"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n" +
"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
"    <Enabled>true</Enabled>\r\n" +
"    <Hidden>false</Hidden>\r\n" +
"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
"    <WakeToRun>false</WakeToRun>\r\n" +
"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
"    <Priority>7</Priority>\r\n" +
"  </Settings>\r\n" +
"  <Actions Context=\"Author\"><Exec><Command>" + SecurityElement.Escape(exePath) + "</Command></Exec></Actions>\r\n" +
"</Task>\r\n";
            string tmp = Path.Combine(Path.GetTempPath(), "NetTrayMonitor_task.xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            try { return Run("schtasks.exe", "/create /tn \"" + TaskName + "\" /xml \"" + tmp + "\" /f") == 0; }
            finally { try { File.Delete(tmp); } catch { } }
        }

        public static bool Disable()
        {
            try { return Run("schtasks.exe", "/delete /tn \"" + TaskName + "\" /f") == 0; }
            catch { return false; }
        }

        static int Run(string exe, string args)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd();
                p.StandardError.ReadToEnd();
                p.WaitForExit(15000);
                return p.ExitCode;
            }
        }
    }

    internal sealed class Settings
    {
        public int MiniX = int.MinValue, MiniY = int.MinValue;
        public bool MiniVisible = true;
        public bool ProtectOnStart = true;   // allow-list mode switched on when the program starts
        public bool AllowLan = true;         // router, printers and other home devices stay reachable
        public bool ShowSystem = false;      // list programs from the Windows folder
        public bool IntroShown = false;
        public readonly HashSet<string> Allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetTrayMonitor"); }
        }
        static string FilePath { get { return Path.Combine(Dir, "settings.ini"); } }
        static string AllowedPath { get { return Path.Combine(Dir, "allowed.txt"); } }

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                if (File.Exists(FilePath))
                {
                    foreach (string line in File.ReadAllLines(FilePath))
                    {
                        int i = line.IndexOf('=');
                        if (i <= 0) continue;
                        string k = line.Substring(0, i).Trim(), v = line.Substring(i + 1).Trim();
                        int n;
                        switch (k)
                        {
                            case "MiniX": if (int.TryParse(v, out n)) s.MiniX = n; break;
                            case "MiniY": if (int.TryParse(v, out n)) s.MiniY = n; break;
                            case "MiniVisible": s.MiniVisible = v == "1"; break;
                            case "ProtectOnStart": s.ProtectOnStart = v == "1"; break;
                            case "AllowLan": s.AllowLan = v == "1"; break;
                            case "ShowSystem": s.ShowSystem = v == "1"; break;
                            case "IntroShown": s.IntroShown = v == "1"; break;
                        }
                    }
                }
                if (File.Exists(AllowedPath))
                    foreach (string line in File.ReadAllLines(AllowedPath))
                        if (line.Trim().Length > 0) s.Allowed.Add(line.Trim());
            }
            catch { }
            return s;
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Dir);
                File.WriteAllLines(FilePath, new[]
                {
                    "MiniX=" + MiniX,
                    "MiniY=" + MiniY,
                    "MiniVisible=" + (MiniVisible ? "1" : "0"),
                    "ProtectOnStart=" + (ProtectOnStart ? "1" : "0"),
                    "AllowLan=" + (AllowLan ? "1" : "0"),
                    "ShowSystem=" + (ShowSystem ? "1" : "0"),
                    "IntroShown=" + (IntroShown ? "1" : "0")
                });
                var list = new List<string>(Allowed);
                list.Sort(StringComparer.OrdinalIgnoreCase);
                File.WriteAllLines(AllowedPath, list.ToArray());
            }
            catch { }
        }
    }
}
