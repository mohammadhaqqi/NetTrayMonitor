// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Collections.Generic;

namespace NetTrayMonitor
{
    /// <summary>Glue between the settings (allow-list) and the WFP filters.</summary>
    internal sealed class Protection : IDisposable
    {
        readonly Settings settings;
        readonly WfpGuard wfp = new WfpGuard();
        readonly bool demo;
        bool demoActive;

        public event EventHandler Changed;
        public string LastError { get; private set; }

        public Protection(Settings settings, bool demo)
        {
            this.settings = settings;
            this.demo = demo;
        }

        public bool Active { get { return demo ? demoActive : wfp.Active; } }
        public Settings Settings { get { return settings; } }

        public bool IsAllowed(string path) { return path != null && settings.Allowed.Contains(path); }

        public bool Enable()
        {
            try
            {
                if (demo) demoActive = true;
                else wfp.Enable(new List<string>(settings.Allowed), settings.AllowLan);
                LastError = null;
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return false;
            }
            finally { Raise(); }
        }

        public void Disable()
        {
            if (demo) demoActive = false; else wfp.Disable();
            Raise();
        }

        /// <summary>Adds/removes a program from the allow-list (applied immediately if protection is on).</summary>
        public bool SetAllowed(string path, bool allow)
        {
            if (string.IsNullOrEmpty(path)) return false;
            bool ok = true;
            if (allow) settings.Allowed.Add(path); else settings.Allowed.Remove(path);
            settings.Save();
            if (Active && !demo)
            {
                if (allow) ok = wfp.Allow(path); else wfp.Disallow(path);
            }
            Raise();
            return ok;
        }

        public void SetAllowLan(bool value)
        {
            settings.AllowLan = value;
            settings.Save();
            if (Active) Enable();   // rebuild the filters with the new option
            else Raise();
        }

        /// <summary>Why a ticked program could not be allowed (null if fine).</summary>
        public string ErrorFor(string path)
        {
            string e;
            return path != null && !demo && wfp.AppErrors.TryGetValue(path, out e) ? e : null;
        }

        void Raise() { var h = Changed; if (h != null) h(this, EventArgs.Empty); }

        public void Dispose() { wfp.Disable(); }
    }
}
