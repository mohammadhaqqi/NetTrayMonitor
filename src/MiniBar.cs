// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace NetTrayMonitor
{
    /// <summary>Draws the live numbers into the notification-area icon.</summary>
    internal static class TrayIconRenderer
    {
        static readonly Color DownColor = Color.FromArgb(95, 230, 135);
        static readonly Color UpColor = Color.FromArgb(255, 175, 70);

        public static Icon Render(double down, double up, bool protectedMode)
        {
            Size sz = SystemInformation.SmallIconSize;
            int w = Math.Max(16, sz.Width), h = Math.Max(16, sz.Height);
            using (var bmp = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.Clear(Color.Transparent);
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (var bg = new SolidBrush(Color.FromArgb(240, 22, 22, 22)))
                        g.FillRectangle(bg, 0, 0, w, h);
                    if (protectedMode)
                        using (var pen = new Pen(Color.FromArgb(60, 200, 255), Math.Max(1f, w / 16f)))
                            g.DrawRectangle(pen, 0, 0, w - 1, h - 1);   // blue frame = protection on
                    g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                    DrawFit(g, Fmt.Tiny(down), DownColor, new RectangleF(0, 0, w, h / 2f));
                    DrawFit(g, Fmt.Tiny(up), UpColor, new RectangleF(0, h / 2f, w, h / 2f));
                }
                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (var tmp = Icon.FromHandle(hIcon))
                        return (Icon)tmp.Clone();
                }
                finally { try { Native.DestroyIcon(hIcon); } catch { } }
            }
        }

        static void DrawFit(Graphics g, string text, Color color, RectangleF rect)
        {
            using (var font = new Font("Segoe UI", rect.Height * 1.22f, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var brush = new SolidBrush(color))
            {
                var fmt = StringFormat.GenericTypographic;
                SizeF m = g.MeasureString(text, font, PointF.Empty, fmt);
                float sx = m.Width > rect.Width - 0.5f ? (rect.Width - 0.5f) / m.Width : 1f;
                GraphicsState state = g.Save();
                g.TranslateTransform(rect.X + rect.Width / 2f, rect.Y + rect.Height / 2f);
                g.ScaleTransform(sx, 1f);
                g.DrawString(text, font, brush, -m.Width / 2f, -m.Height / 2f, fmt);
                g.Restore(state);
            }
        }
    }

    /// <summary>
    /// Small always-on-top bar with the live speeds. Drag it onto the taskbar next to the clock.
    /// </summary>
    internal sealed class MiniBar : Form
    {
        readonly Label lblDown, lblUp;
        readonly Panel strip;
        readonly ToolTip tip = new ToolTip();
        public event EventHandler OpenRequested;
        public event EventHandler Moved;

        public MiniBar(ContextMenuStrip menu)
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            BackColor = Color.FromArgb(28, 28, 28);
            ContextMenuStrip = menu;
            Text = "NetTray Monitor";
            AutoScaleMode = AutoScaleMode.None;

            var font = new Font("Segoe UI", 9f, FontStyle.Bold);
            lblDown = MakeLabel(font, Color.FromArgb(95, 230, 135));
            lblUp = MakeLabel(font, Color.FromArgb(255, 175, 70));
            lblDown.Text = "↓ 0 B/s";
            lblUp.Text = "↑ 0 B/s";
            strip = new Panel { BackColor = Color.FromArgb(70, 70, 70) };
            Controls.Add(lblDown);
            Controls.Add(lblUp);
            Controls.Add(strip);

            Size textSize = TextRenderer.MeasureText("↓ 888.88 MB/s", font);
            int width = textSize.Width + 18;
            int height = ComputeHeight(textSize.Height);
            ClientSize = new Size(width, height);

            MouseDown += OnMouseDownDrag;
            foreach (Control c in Controls) { c.MouseDown += OnMouseDownDrag; c.ContextMenuStrip = menu; }
            SetProtected(false);
        }

        static int ComputeHeight(int lineHeight)
        {
            int min = lineHeight * 2 + 4;
            try
            {
                Rectangle b = Screen.PrimaryScreen.Bounds, wa = Screen.PrimaryScreen.WorkingArea;
                int tb = b.Height - wa.Height;               // bottom/top taskbar height
                if (tb >= min && tb <= min * 2) return tb;   // same height as the taskbar
            }
            catch { }
            return min;
        }

        Label MakeLabel(Font font, Color color)
        {
            return new Label
            {
                AutoSize = false,
                Font = font,
                ForeColor = color,
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.MiddleLeft,
                UseMnemonic = false
            };
        }

        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            if (lblDown == null) return;
            int half = ClientSize.Height / 2;
            strip.SetBounds(0, 0, 4, ClientSize.Height);
            lblDown.SetBounds(9, 1, ClientSize.Width - 10, half - 1);
            lblUp.SetBounds(9, half, ClientSize.Width - 10, ClientSize.Height - half - 1);
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x00000080;   // WS_EX_TOOLWINDOW (not in Alt+Tab)
                cp.ExStyle |= 0x08000000;   // WS_EX_NOACTIVATE (never steals focus)
                cp.ExStyle |= 0x00000008;   // WS_EX_TOPMOST
                return cp;
            }
        }

        void OnMouseDownDrag(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Left) return;
            if (e.Clicks >= 2)
            {
                var h = OpenRequested; if (h != null) h(this, EventArgs.Empty);
                return;
            }
            try
            {
                Native.ReleaseCapture();
                Native.SendMessage(Handle, 0xA1 /*WM_NCLBUTTONDOWN*/, new IntPtr(2 /*HTCAPTION*/), IntPtr.Zero);
            }
            catch { }
            var m = Moved; if (m != null) m(this, EventArgs.Empty);
        }

        /// <summary>Blue strip on the left = protection (allow-list) is on.</summary>
        public void SetProtected(bool on)
        {
            strip.BackColor = on ? Color.FromArgb(60, 200, 255) : Color.FromArgb(70, 70, 70);
            string t = (on ? "Protection ON: internet only for the allowed programs\n" : "Protection OFF\n") +
                       "Drag me anywhere (e.g. next to the clock). Double-click = open the program list";
            foreach (Control c in Controls) tip.SetToolTip(c, t);
            tip.SetToolTip(this, t);
        }

        public void SetRates(double down, double up)
        {
            lblDown.Text = "↓ " + Fmt.Rate(down);
            lblUp.Text = "↑ " + Fmt.Rate(up);
        }

        /// <summary>The taskbar pulls itself to the front when clicked; push the bar back on top.</summary>
        public void KeepOnTop()
        {
            try
            {
                Native.SetWindowPos(Handle, Native.HWND_TOPMOST, 0, 0, 0, 0,
                    Native.SWP_NOMOVE | Native.SWP_NOSIZE | Native.SWP_NOACTIVATE);
            }
            catch { }
        }

        public void PlaceDefault()
        {
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(wa.Right - Width - 8, wa.Bottom - Height - 8);
        }

        public void PlaceAt(int x, int y)
        {
            var r = new Rectangle(x, y, Width, Height);
            foreach (Screen s in Screen.AllScreens)
            {
                if (s.Bounds.IntersectsWith(r)) { Location = new Point(x, y); return; }
            }
            PlaceDefault();
        }
    }
}
