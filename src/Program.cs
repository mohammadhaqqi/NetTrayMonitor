// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace NetTrayMonitor
{
    internal sealed class TrayApp : ApplicationContext
    {
        readonly bool demo;
        readonly Settings settings;
        readonly NetMonitor mon = new NetMonitor();
        readonly Protection prot;
        readonly EtwNetTracer tracer;
        readonly NotifyIcon tray;
        readonly ContextMenuStrip menu;
        readonly ToolStripMenuItem miProtect, miProtectOnStart, miBar, miAuto;
        readonly MiniBar bar;
        readonly System.Windows.Forms.Timer timer;
        MainForm main;
        Icon currentIcon;
        int ticks;

        public TrayApp(bool demo, bool showMain)
        {
            this.demo = demo;
            settings = Settings.Load();
            mon.Demo = demo;
            prot = new Protection(settings, demo);

            // ---- menu (shared by the tray icon and the speed bar) ----
            menu = new ContextMenuStrip();
            var miOpen = new ToolStripMenuItem("Show programs && control access", null, (s, e) => ShowMain());
            miOpen.Font = new Font(miOpen.Font, FontStyle.Bold);
            miProtect = new ToolStripMenuItem("Protection: allow only the ticked programs", null, (s, e) => ToggleProtection());
            miProtectOnStart = new ToolStripMenuItem("Turn protection on when the app starts", null, (s, e) =>
            {
                settings.ProtectOnStart = !settings.ProtectOnStart; settings.Save();
            });
            miBar = new ToolStripMenuItem("Show speed bar", null, (s, e) => ToggleBar());
            var miReset = new ToolStripMenuItem("Reset speed bar position", null, (s, e) => { bar.PlaceDefault(); SaveBarPos(); if (!bar.Visible) ToggleBar(); });
            miAuto = new ToolStripMenuItem("Start with Windows", null, (s, e) => ToggleAutoStart());
            var miAbout = new ToolStripMenuItem("About NetTray Monitor…", null, (s, e) => AppInfo.ShowAbout(null));
            var miExit = new ToolStripMenuItem("Exit (all programs go back to normal)", null, (s, e) => ExitApp());
            menu.Items.AddRange(new ToolStripItem[] {
                miOpen, new ToolStripSeparator(),
                miProtect, miProtectOnStart, new ToolStripSeparator(),
                miBar, miReset, miAuto, new ToolStripSeparator(),
                miAbout, miExit });
            menu.Opening += (s, e) =>
            {
                miProtect.Checked = prot.Active;
                miProtectOnStart.Checked = settings.ProtectOnStart;
                miBar.Checked = bar.Visible;
                miAuto.Checked = !demo && AutoStart.IsEnabled();
            };

            // ---- tray icon ----
            currentIcon = TrayIconRenderer.Render(0, 0, false);
            tray = new NotifyIcon { Icon = currentIcon, Text = "NetTray Monitor", ContextMenuStrip = menu, Visible = true };
            tray.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) ToggleMain(); };

            // ---- floating speed bar ----
            bar = new MiniBar(menu);
            bar.OpenRequested += (s, e) => ShowMain();
            bar.Moved += (s, e) => SaveBarPos();
            if (settings.MiniX != int.MinValue) bar.PlaceAt(settings.MiniX, settings.MiniY); else bar.PlaceDefault();
            if (settings.MiniVisible) bar.Show();

            // ---- version 1 left permanent firewall rules: remove them so "closed = normal" holds ----
            if (!demo)
            {
                try
                {
                    var removed = LegacyFirewallRules.RemoveAll();
                    if (removed.Count > 0)
                        NetTrayMonitor.MainForm.Msg("Permanent firewall block rules created by the previous version were removed for:\n\n" +
                            string.Join("\n", removed.ToArray()) +
                            "\n\nFrom now on, blocking only applies while NetTray Monitor is running.", MessageBoxIcon.Information);
                }
                catch { }
            }

            // ---- per-process traffic (ETW) ----
            if (!demo)
            {
                tracer = new EtwNetTracer();
                tracer.Packet += mon.Add;
                try { tracer.Start(false); }
                catch
                {
                    try { tracer.Start(true); }
                    catch (Exception ex)
                    {
                        NetTrayMonitor.MainForm.Msg("Could not start network monitoring.\n\n" + ex.Message +
                            "\n\nMake sure the app runs as administrator.", MessageBoxIcon.Error);
                    }
                }
            }

            // ---- allow-list protection ----
            prot.Changed += (s, e) => UpdateIndicators();
            if (settings.ProtectOnStart && !prot.Enable())
            {
                NetTrayMonitor.MainForm.Msg("Could not turn protection on, so all programs keep normal internet access.\n\n" + prot.LastError, MessageBoxIcon.Error);
            }

            timer = new System.Windows.Forms.Timer { Interval = 1000 };
            timer.Tick += OnTick;
            timer.Start();
            UpdateIndicators();

            if (prot.Active && !settings.IntroShown)
            {
                settings.IntroShown = true;
                settings.Save();
                ShowMain();
                NetTrayMonitor.MainForm.Msg(
                    "Protection is ON: the internet is blocked for every program except the ones you tick ✓.\n\n" +
                    "• Tick your browser and the programs you need.\n" +
                    "• If you control this PC remotely (remote desktop, Claude, etc.), tick that app too.\n" +
                    "• When you exit NetTray Monitor, every program goes back to normal immediately.",
                    MessageBoxIcon.Information);
            }
            else if (showMain) ShowMain();
        }

        void OnTick(object sender, EventArgs e)
        {
            ticks++;
            mon.Tick();

            double down = mon.RecvRate, up = mon.SentRate;
            Icon old = currentIcon;
            currentIcon = TrayIconRenderer.Render(down, up, prot.Active);
            tray.Icon = currentIcon;
            if (old != null) old.Dispose();

            string tip = (prot.Active ? "Protection ON\n" : "") +
                         "↓ " + Fmt.Rate(down) + " (" + Fmt.Mbps(down) + ")\n↑ " + Fmt.Rate(up) + " (" + Fmt.Mbps(up) + ")";
            tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;

            if (bar.Visible) { bar.SetRates(down, up); bar.KeepOnTop(); }
            if (main != null && main.Visible) main.RefreshView();

            // Safety net: if the private kernel session delivers nothing, fall back to "NT Kernel Logger".
            if (!demo && tracer != null && ticks == 12 && mon.EventCount == 0 && !tracer.UsingKernelLogger)
            {
                try { tracer.Start(true); } catch { try { tracer.Start(false); } catch { } }
            }
        }

        void UpdateIndicators()
        {
            bar.SetProtected(prot.Active);
        }

        void ToggleProtection()
        {
            if (prot.Active) prot.Disable();
            else if (!prot.Enable())
                NetTrayMonitor.MainForm.Msg("Could not turn protection on:\n" + prot.LastError, MessageBoxIcon.Error);
        }

        void ShowMain()
        {
            if (main == null || main.IsDisposed) main = new MainForm(mon, prot);
            if (!main.Visible) main.Show();
            if (main.WindowState == FormWindowState.Minimized) main.WindowState = FormWindowState.Normal;
            main.Activate();
        }

        void ToggleMain()
        {
            if (main != null && !main.IsDisposed && main.Visible && main.WindowState != FormWindowState.Minimized) main.Hide();
            else ShowMain();
        }

        void ToggleBar()
        {
            if (bar.Visible) bar.Hide(); else { bar.Show(); bar.KeepOnTop(); }
            settings.MiniVisible = bar.Visible;
            settings.Save();
        }

        void SaveBarPos()
        {
            settings.MiniX = bar.Left;
            settings.MiniY = bar.Top;
            settings.Save();
        }

        void ToggleAutoStart()
        {
            if (demo) return;
            bool ok;
            if (AutoStart.IsEnabled()) ok = AutoStart.Disable();
            else ok = AutoStart.Enable(Application.ExecutablePath);
            if (!ok) NetTrayMonitor.MainForm.Msg("Could not change 'Start with Windows' (Task Scheduler).", MessageBoxIcon.Warning);
        }

        void ExitApp()
        {
            timer.Stop();
            SaveBarPos();
            prot.Dispose();                 // removes all blocking immediately
            if (tracer != null) tracer.Stop();
            tray.Visible = false;
            tray.Dispose();
            if (main != null && !main.IsDisposed) { main.ReallyClose = true; main.Close(); }
            bar.Close();
            ExitThread();
        }
    }

    internal static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
            bool demo = args.Any(a => string.Equals(a, "--demo", StringComparison.OrdinalIgnoreCase));
            bool show = args.Any(a => string.Equals(a, "--show", StringComparison.OrdinalIgnoreCase));

            bool created;
            using (var mutex = new Mutex(true, "NetTrayMonitor_SingleInstance_v1", out created))
            {
                if (!created) return;

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.ThreadException += (s, e) =>
                    NetTrayMonitor.MainForm.Msg("Unexpected error:\n" + e.Exception.Message, MessageBoxIcon.Error);

                if (!demo && !IsAdmin())
                {
                    NetTrayMonitor.MainForm.Msg("NetTray Monitor needs administrator rights to see every program's traffic and control internet access.\n\nRight-click it and choose \"Run as administrator\".", MessageBoxIcon.Warning);
                    return;
                }

                Application.Run(new TrayApp(demo, show));
            }
        }

        static bool IsAdmin()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }
}
