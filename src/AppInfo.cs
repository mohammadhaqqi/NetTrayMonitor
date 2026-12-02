// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System.Diagnostics;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("NetTray Monitor")]
[assembly: AssemblyDescription("Live per-program network usage and allow-list internet control for Windows")]
[assembly: AssemblyCompany("Mohammad Haqqi")]
[assembly: AssemblyProduct("NetTray Monitor")]
[assembly: AssemblyCopyright("Copyright © 2026 Mohammad Haqqi")]
[assembly: AssemblyVersion("2.0.0.0")]
[assembly: AssemblyFileVersion("2.0.0.0")]

namespace NetTrayMonitor
{
    internal static class AppInfo
    {
        public const string Version = "2.0";
        public const string Author = "Mohammad Haqqi";
        public const string RepoUrl = "https://github.com/mohammadhaqqi/NetTrayMonitor";
        public static string Credit { get { return "NetTray Monitor " + Version + "  •  Designed & developed by " + Author + "  •  © 2026"; } }

        public static void ShowAbout(IWin32Window owner)
        {
            string text =
                "NetTray Monitor " + Version + "\n\n" +
                "Live download/upload speed next to the clock, per-program network usage, " +
                "and an allow-list mode that blocks the internet for every program except the ones you choose.\n\n" +
                "Designed & developed by " + Author + "\n" +
                "Copyright © 2026 " + Author + "\n" +
                "Released under the MIT License." +
                (RepoUrl.Length > 0 ? "\n\n" + RepoUrl + "\n\nOpen the project page now?" : "");
            if (RepoUrl.Length > 0)
            {
                if (MessageBox.Show(owner, text, "About NetTray Monitor", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    try { Process.Start(RepoUrl); } catch { }
                }
            }
            else MessageBox.Show(owner, text, "About NetTray Monitor", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
