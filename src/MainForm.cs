// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

namespace NetTrayMonitor
{
    internal sealed class MainForm : Form
    {
        readonly NetMonitor mon;
        readonly Protection prot;
        readonly Settings settings;

        readonly Panel statusPanel;
        readonly Label lblStatus, lblSummary;
        readonly Button btnToggle;
        readonly CheckBox chkLan, chkSystem;
        readonly TextBox txtSearch;
        readonly ListView lv;
        readonly Dictionary<string, ListViewItem> items = new Dictionary<string, ListViewItem>(StringComparer.OrdinalIgnoreCase);
        readonly AppComparer comparer;

        bool suppress;
        bool blockDoubleClickToggle;
        public bool ReallyClose;

        static readonly Color AllowedColor = Color.FromArgb(0, 120, 40);
        static readonly Color BlockedColor = Color.FromArgb(185, 30, 30);

        public MainForm(NetMonitor mon, Protection prot)
        {
            this.mon = mon;
            this.prot = prot;
            this.settings = prot.Settings;
            comparer = new AppComparer(prot) { Col = 3, Desc = true };

            Text = "NetTray Monitor — Per-App Internet Control";
            Font = new Font("Segoe UI", 9.5f);
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1150, 650);
            MinimumSize = new Size(760, 420);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            // ---- status bar (protection on/off) ----
            statusPanel = new Panel { Dock = DockStyle.Top, Height = 48, Padding = new Padding(8) };
            lblStatus = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.White, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold) };
            btnToggle = new Button { Dock = DockStyle.Right, Width = 150, FlatStyle = FlatStyle.Flat, BackColor = Color.White, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
            btnToggle.Click += (s, e) => ToggleProtection();
            statusPanel.Controls.Add(lblStatus);
            statusPanel.Controls.Add(btnToggle);

            lblSummary = new Label { Dock = DockStyle.Top, Height = 32, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 10, 0), Font = new Font("Segoe UI", 10f, FontStyle.Bold) };

            // ---- options ----
            var options = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 36, WrapContents = false, Padding = new Padding(6, 6, 6, 0) };
            chkLan = new CheckBox { Text = "Allow local network (router, printer, home devices)", AutoSize = true, Checked = settings.AllowLan, Margin = new Padding(3, 2, 12, 0) };
            chkLan.CheckedChanged += (s, e) => { if (!suppress) { prot.SetAllowLan(chkLan.Checked); } };
            chkSystem = new CheckBox { Text = "Show Windows system programs", AutoSize = true, Checked = settings.ShowSystem, Margin = new Padding(3, 2, 12, 0) };
            chkSystem.CheckedChanged += (s, e) => { settings.ShowSystem = chkSystem.Checked; settings.Save(); RefreshView(); };
            var lblSearch = new Label { Text = "Search:", AutoSize = true, Margin = new Padding(12, 5, 3, 0) };
            txtSearch = new TextBox { Width = 200, Margin = new Padding(3, 1, 3, 0) };
            txtSearch.TextChanged += (s, e) => RefreshView();
            options.Controls.AddRange(new Control[] { chkLan, chkSystem, lblSearch, txtSearch });

            // ---- programs list ----
            lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                CheckBoxes = true,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                ListViewItemSorter = comparer
            };
            lv.Columns.Add("Program  (✓ = allowed to use the internet)", 280);
            lv.Columns.Add("Description", 190);
            lv.Columns.Add("Processes", 75);
            lv.Columns.Add("↓ Download", 100);
            lv.Columns.Add("↑ Upload", 100);
            lv.Columns.Add("Total ↓", 95);
            lv.Columns.Add("Total ↑", 95);
            lv.Columns.Add("Status", 95);
            lv.Columns.Add("Path", 380);
            EnableDoubleBuffer(lv);
            lv.ItemChecked += OnItemChecked;
            lv.ItemCheck += (s, e) => { if (blockDoubleClickToggle && !suppress) e.NewValue = e.CurrentValue; };
            lv.MouseDown += (s, e) => { blockDoubleClickToggle = e.Clicks > 1; };
            lv.MouseUp += (s, e) => { blockDoubleClickToggle = false; };
            lv.ColumnClick += OnColumnClick;

            // ---- bottom ----
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, WrapContents = false, Padding = new Padding(6, 6, 6, 0) };
            var btnAdd = new Button { Text = "Allow a program that is not running (choose .exe)…", AutoSize = true, Margin = new Padding(3, 0, 12, 0) };
            btnAdd.Click += (s, e) => AllowFromFile();
            var lblHint = new Label { AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(3, 6, 3, 0),
                Text = "Tick ✓ a program to let it use the internet. When NetTray Monitor exits, every program goes back to normal automatically." };
            bottom.Controls.Add(btnAdd);
            bottom.Controls.Add(lblHint);

            var credit = new Label
            {
                Dock = DockStyle.Bottom, Height = 22, TextAlign = ContentAlignment.MiddleRight,
                Padding = new Padding(0, 0, 10, 0), ForeColor = Color.DimGray,
                Text = AppInfo.Credit, Cursor = Cursors.Hand, UseMnemonic = false
            };
            credit.Click += (s, e) => AppInfo.ShowAbout(this);

            Controls.Add(lv);
            Controls.Add(bottom);
            Controls.Add(credit);
            Controls.Add(options);
            Controls.Add(lblSummary);
            Controls.Add(statusPanel);

            prot.Changed += OnProtectionChanged;
            VisibleChanged += (s, e) => { if (Visible) { mon.ScanProcesses(); UpdateStatus(); RefreshView(); } };
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!ReallyClose && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;   // only hide; the program keeps running next to the clock
                Hide();
                return;
            }
            prot.Changed -= OnProtectionChanged;
            base.OnFormClosing(e);
        }

        void OnProtectionChanged(object sender, EventArgs e)
        {
            if (IsDisposed) return;
            UpdateStatus();
            RefreshView();
        }

        void ToggleProtection()
        {
            if (prot.Active) prot.Disable();
            else if (!prot.Enable()) Msg("Could not turn protection on:\n" + prot.LastError, MessageBoxIcon.Error);
        }

        void UpdateStatus()
        {
            suppress = true;
            try { chkLan.Checked = settings.AllowLan; } finally { suppress = false; }

            if (prot.Active)
            {
                statusPanel.BackColor = Color.FromArgb(30, 125, 55);
                lblStatus.Text = string.Format("Protection ON: internet is blocked for every program except the ticked ones ✓   ({0} allowed)", settings.Allowed.Count);
                btnToggle.Text = "Turn protection off";
            }
            else if (prot.LastError != null)
            {
                statusPanel.BackColor = Color.FromArgb(185, 30, 30);
                lblStatus.Text = "Could not turn protection on: " + prot.LastError;
                btnToggle.Text = "Try again";
            }
            else
            {
                statusPanel.BackColor = Color.FromArgb(95, 95, 95);
                lblStatus.Text = "Protection OFF: all programs use the internet normally.";
                btnToggle.Text = "Turn protection on";
            }
        }

        static void EnableDoubleBuffer(Control c)
        {
            try
            {
                typeof(Control).GetProperty("DoubleBuffered", BindingFlags.NonPublic | BindingFlags.Instance)
                    .SetValue(c, true, null);
            }
            catch { }
        }

        public void RefreshView()
        {
            if (!Visible) return;

            lblSummary.Text = string.Format("↓ Download: {0}        ↑ Upload: {1}        Since start:  ↓ {2}   ↑ {3}",
                Fmt.Rate(mon.RecvRate) + "  (" + Fmt.Mbps(mon.RecvRate) + ")",
                Fmt.Rate(mon.SentRate) + "  (" + Fmt.Mbps(mon.SentRate) + ")",
                Fmt.Bytes(mon.RecvTotal), Fmt.Bytes(mon.SentTotal));

            foreach (string p in settings.Allowed) mon.EnsureApp(p);

            string q = txtSearch.Text.Trim();
            DateTime now = DateTime.Now;
            bool active = prot.Active;

            suppress = true;
            lv.BeginUpdate();
            try
            {
                var shown = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (AppStat a in mon.Apps.Values)
                {
                    bool allowed = prot.IsAllowed(a.Path);
                    bool recent = (now - a.LastActive).TotalSeconds < 60;
                    bool show = allowed || recent || (a.ProcessCount > 0 && a.Path != null && (chkSystem.Checked || !a.IsSystem));
                    if (show && q.Length > 0)
                    {
                        show = Contains(a.Name, q) || Contains(a.Description, q) || Contains(a.Path, q);
                    }
                    if (!show) continue;
                    shown.Add(a.Key);

                    ListViewItem it;
                    if (!items.TryGetValue(a.Key, out it))
                    {
                        it = new ListViewItem(new[] { "", "", "", "", "", "", "", "", "" }) { Tag = a, UseItemStyleForSubItems = false };
                        items[a.Key] = it;
                        lv.Items.Add(it);
                    }

                    string err = allowed ? prot.ErrorFor(a.Path) : null;
                    string state; Color stateColor;
                    if (a.Path == null) { state = "—"; stateColor = Color.Gray; }
                    else if (!active) { state = allowed ? "Allowed" : "Normal"; stateColor = allowed ? AllowedColor : Color.Gray; }
                    else if (err != null) { state = "Error " + err; stateColor = BlockedColor; }
                    else if (allowed) { state = "Allowed ✓"; stateColor = AllowedColor; }
                    else { state = "Blocked ✗"; stateColor = BlockedColor; }

                    SetText(it, 0, a.Name);
                    SetText(it, 1, a.Description ?? "");
                    SetText(it, 2, a.ProcessCount > 0 ? a.ProcessCount.ToString() : "Not running");
                    SetText(it, 3, Fmt.Rate(a.RecvRate));
                    SetText(it, 4, Fmt.Rate(a.SentRate));
                    SetText(it, 5, Fmt.Bytes(a.RecvTotal));
                    SetText(it, 6, Fmt.Bytes(a.SentTotal));
                    SetText(it, 7, state);
                    SetText(it, 8, a.Path ?? "— (system process)");
                    if (it.Checked != allowed) it.Checked = allowed;

                    Color fc = a.ProcessCount == 0 ? Color.Gray : SystemColors.WindowText;
                    for (int i = 0; i < it.SubItems.Count; i++)
                    {
                        Color want = i == 7 ? stateColor : fc;
                        if (it.SubItems[i].ForeColor != want) it.SubItems[i].ForeColor = want;
                    }
                    SetBold(it, allowed);
                }

                var gone = new List<string>();
                foreach (var kv in items) if (!shown.Contains(kv.Key) || !mon.Apps.ContainsKey(kv.Key)) gone.Add(kv.Key);
                foreach (string k in gone) { lv.Items.Remove(items[k]); items.Remove(k); }

                lv.Sort();
            }
            finally
            {
                lv.EndUpdate();
                suppress = false;
            }
        }

        Font boldFont;
        void SetBold(ListViewItem it, bool bold)
        {
            if (boldFont == null) boldFont = new Font(lv.Font, FontStyle.Bold);
            Font want = bold ? boldFont : lv.Font;
            if (it.SubItems[0].Font != want) it.SubItems[0].Font = want;
        }

        static bool Contains(string s, string q)
        {
            return s != null && s.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        static void SetText(ListViewItem it, int col, string text)
        {
            if (col == 0) { if (it.Text != text) it.Text = text; return; }
            if (it.SubItems[col].Text != text) it.SubItems[col].Text = text;
        }

        void OnColumnClick(object sender, ColumnClickEventArgs e)
        {
            if (comparer.Col == e.Column) comparer.Desc = !comparer.Desc;
            else { comparer.Col = e.Column; comparer.Desc = e.Column >= 2 && e.Column <= 6; }
            suppress = true;
            try { lv.Sort(); } finally { suppress = false; }
        }

        void OnItemChecked(object sender, ItemCheckedEventArgs e)
        {
            if (suppress) return;
            var a = (AppStat)e.Item.Tag;
            bool allow = e.Item.Checked;
            string msg = TrySetAllowed(a.Path, a.Name, allow);
            if (msg != null)
            {
                suppress = true;
                try { e.Item.Checked = prot.IsAllowed(a.Path); } finally { suppress = false; }
                if (msg.Length > 0) Msg(msg, MessageBoxIcon.Warning);
            }
            UpdateStatus();
            RefreshView();
        }

        /// <summary>null = done, "" = cancelled, otherwise a message to show.</summary>
        string TrySetAllowed(string path, string name, bool allow)
        {
            if (string.IsNullOrEmpty(path))
                return "The path of this program cannot be read (it is part of Windows), so it cannot be controlled.";

            if (allow && SysPaths.IsSystemFile(path))
            {
                var r = MessageBox.Show(
                    "\"" + name + "\" is a Windows system file.\n\n" +
                    "Allowing it may let several Windows services use the internet at once (for example, svchost.exe runs Windows Update), which can use up your data plan.\n\nAllow it anyway?",
                    "Confirm", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                if (r != DialogResult.Yes) return "";
            }

            if (!prot.SetAllowed(path, allow))
                return "The program was added to the list, but it could not be allowed right now (" + (prot.ErrorFor(path) ?? "?") + ").";
            return null;
        }

        void AllowFromFile()
        {
            using (var dlg = new OpenFileDialog { Filter = "Programs (*.exe)|*.exe", Title = "Choose the program you want to allow on the internet" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                string msg = TrySetAllowed(dlg.FileName, Path.GetFileName(dlg.FileName), true);
                if (!string.IsNullOrEmpty(msg)) Msg(msg, MessageBoxIcon.Warning);
                UpdateStatus();
                RefreshView();
            }
        }

        internal static void Msg(string text, MessageBoxIcon icon)
        {
            MessageBox.Show(text, "NetTray Monitor", MessageBoxButtons.OK, icon);
        }

        sealed class AppComparer : IComparer
        {
            readonly Protection prot;
            public int Col;
            public bool Desc;
            public AppComparer(Protection prot) { this.prot = prot; }

            public int Compare(object a, object b)
            {
                var x = (AppStat)((ListViewItem)a).Tag;
                var y = (AppStat)((ListViewItem)b).Tag;
                int c;
                switch (Col)
                {
                    case 0: c = string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase); break;
                    case 1: c = string.Compare(x.Description ?? "", y.Description ?? "", StringComparison.OrdinalIgnoreCase); break;
                    case 2: c = x.ProcessCount.CompareTo(y.ProcessCount); break;
                    case 3: c = x.RecvRate.CompareTo(y.RecvRate); break;
                    case 4: c = x.SentRate.CompareTo(y.SentRate); break;
                    case 5: c = x.RecvTotal.CompareTo(y.RecvTotal); break;
                    case 6: c = x.SentTotal.CompareTo(y.SentTotal); break;
                    case 7: c = prot.IsAllowed(x.Path).CompareTo(prot.IsAllowed(y.Path)); break;
                    default: c = string.Compare(x.Path ?? "", y.Path ?? "", StringComparison.OrdinalIgnoreCase); break;
                }
                if (c != 0) return Desc ? -c : c;
                // ties: allowed first, then most used, then name
                c = prot.IsAllowed(y.Path).CompareTo(prot.IsAllowed(x.Path));
                if (c == 0) c = (y.RecvTotal + y.SentTotal).CompareTo(x.RecvTotal + x.SentTotal);
                if (c == 0) c = string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);
                return c;
            }
        }
    }
}
