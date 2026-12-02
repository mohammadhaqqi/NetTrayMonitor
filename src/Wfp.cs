// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace NetTrayMonitor
{
    /// <summary>
    /// "Allow only the programs I choose" using the Windows Filtering Platform.
    ///
    /// All filters live in a DYNAMIC WFP session: Windows deletes them automatically the moment
    /// this process ends (normal exit, crash, or kill), so the PC always returns to its normal state
    /// when NetTray Monitor is not running. Nothing is written to the firewall configuration.
    /// </summary>
    internal sealed class WfpGuard : IDisposable
    {
        // ---------- fwpuclnt.dll ----------
        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmEngineClose0(IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, IntPtr subLayer, IntPtr sd);
        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmFilterAdd0(IntPtr engineHandle, IntPtr filter, IntPtr sd, out ulong id);
        [DllImport("fwpuclnt.dll")]
        static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
        static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
        [DllImport("fwpuclnt.dll")]
        static extern void FwpmFreeMemory0(ref IntPtr p);

        // ---------- constants ----------
        const uint RPC_C_AUTHN_WINNT = 10;
        const uint FWPM_SESSION_FLAG_DYNAMIC = 0x1;
        const int FWP_ACTION_BLOCK = 0x1001, FWP_ACTION_PERMIT = 0x1002;
        const int FWP_UINT8 = 1, FWP_UINT16 = 2, FWP_UINT32 = 3, FWP_BYTE_BLOB_TYPE = 12, FWP_V4_ADDR_MASK = 0x100, FWP_V6_ADDR_MASK = 0x101;
        const int FWP_MATCH_EQUAL = 0, FWP_MATCH_FLAGS_ALL_SET = 6;
        const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1;

        static readonly Guid LAYER_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        static readonly Guid LAYER_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        static readonly Guid LAYER_ACCEPT_V4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        static readonly Guid LAYER_ACCEPT_V6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        static readonly Guid COND_APP_ID = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        static readonly Guid COND_FLAGS = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        static readonly Guid COND_REMOTE_PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        static readonly Guid COND_LOCAL_PORT = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        static readonly Guid COND_REMOTE_ADDR = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

        static readonly Guid SubLayerKey = new Guid("6f1c3a52-8d1e-4f57-9c1b-2a7e5d0b9e41");
        static readonly Guid[] V4Layers = { LAYER_CONNECT_V4, LAYER_ACCEPT_V4 };
        static readonly Guid[] V6Layers = { LAYER_CONNECT_V6, LAYER_ACCEPT_V6 };
        static readonly Guid[] AllLayers = { LAYER_CONNECT_V4, LAYER_CONNECT_V6, LAYER_ACCEPT_V4, LAYER_ACCEPT_V6 };

        IntPtr engine = IntPtr.Zero;
        readonly Dictionary<string, List<ulong>> appFilters = new Dictionary<string, List<ulong>>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> appErrors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public bool Active { get; private set; }

        /// <summary>Programs whose permit rule could not be created (path → reason).</summary>
        public IDictionary<string, string> AppErrors { get { return appErrors; } }

        sealed class Cond
        {
            public Guid Field; public int Match; public int Type; public long Scalar; public IntPtr Ptr;
        }

        /// <summary>Turns protection on: everything blocked except loopback, DNS, DHCP, (LAN) and the allowed programs.</summary>
        public void Enable(IEnumerable<string> allowedPaths, bool allowLan)
        {
            Disable();
            var mem = new Mem();
            try
            {
                // Dynamic session: all filters disappear when the handle closes or the process dies.
                IntPtr session = mem.Zero(72);
                WriteGuid(session, 0, Guid.NewGuid());
                Marshal.WriteIntPtr(session, 16, mem.Str("NetTray Monitor"));
                Marshal.WriteInt32(session, 32, unchecked((int)FWPM_SESSION_FLAG_DYNAMIC));
                Check(FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, session, out engine), "FwpmEngineOpen0");

                IntPtr sub = mem.Zero(72);
                WriteGuid(sub, 0, SubLayerKey);
                Marshal.WriteIntPtr(sub, 16, mem.Str("NetTray Monitor"));
                Marshal.WriteIntPtr(sub, 24, mem.Str("Allow-list: only selected programs may use the network"));
                Marshal.WriteInt16(sub, 64, unchecked((short)0xFFFE));
                Check(FwpmSubLayerAdd0(engine, sub, IntPtr.Zero), "FwpmSubLayerAdd0");

                // --- always-allowed basics (higher weight than the block) ---
                foreach (Guid layer in AllLayers)
                {
                    AddFilter(layer, "Allow loopback", 15, true, new[] { new Cond { Field = COND_FLAGS, Match = FWP_MATCH_FLAGS_ALL_SET, Type = FWP_UINT32, Scalar = FWP_CONDITION_FLAG_IS_LOOPBACK } });
                    AddFilter(layer, "Allow DNS", 14, true, new[] { new Cond { Field = COND_REMOTE_PORT, Match = FWP_MATCH_EQUAL, Type = FWP_UINT16, Scalar = 53 } });
                    AddFilter(layer, "Allow DHCP", 14, true, new[] { new Cond { Field = COND_REMOTE_PORT, Match = FWP_MATCH_EQUAL, Type = FWP_UINT16, Scalar = 67 } });
                    AddFilter(layer, "Allow DHCP", 14, true, new[] { new Cond { Field = COND_LOCAL_PORT, Match = FWP_MATCH_EQUAL, Type = FWP_UINT16, Scalar = 68 } });
                    AddFilter(layer, "Allow DHCPv6", 14, true, new[] { new Cond { Field = COND_REMOTE_PORT, Match = FWP_MATCH_EQUAL, Type = FWP_UINT16, Scalar = 547 } });
                }

                if (allowLan)
                {
                    uint[,] v4 =
                    {
                        { 0x0A000000, 0xFF000000 },   // 10.0.0.0/8
                        { 0xAC100000, 0xFFF00000 },   // 172.16.0.0/12
                        { 0xC0A80000, 0xFFFF0000 },   // 192.168.0.0/16
                        { 0xA9FE0000, 0xFFFF0000 },   // 169.254.0.0/16 link-local
                        { 0xE0000000, 0xF0000000 },   // 224.0.0.0/4 multicast
                        { 0xFFFFFFFF, 0xFFFFFFFF }    // broadcast
                    };
                    for (int i = 0; i < v4.GetLength(0); i++)
                    {
                        IntPtr am = mem.Zero(8);
                        Marshal.WriteInt32(am, 0, unchecked((int)v4[i, 0]));
                        Marshal.WriteInt32(am, 4, unchecked((int)v4[i, 1]));
                        foreach (Guid layer in V4Layers)
                            AddFilter(layer, "Allow local network", 13, true, new[] { new Cond { Field = COND_REMOTE_ADDR, Match = FWP_MATCH_EQUAL, Type = FWP_V4_ADDR_MASK, Ptr = am } });
                    }
                    byte[][] v6 =
                    {
                        new byte[] { 0xfe, 0x80 }, new byte[] { 0xfc, 0x00 }, new byte[] { 0xff, 0x00 }
                    };
                    byte[] prefix = { 10, 7, 8 };   // fe80::/10, fc00::/7, ff00::/8
                    for (int i = 0; i < v6.Length; i++)
                    {
                        IntPtr am = mem.Zero(17);
                        Marshal.WriteByte(am, 0, v6[i][0]);
                        Marshal.WriteByte(am, 1, v6[i][1]);
                        Marshal.WriteByte(am, 16, prefix[i]);
                        foreach (Guid layer in V6Layers)
                            AddFilter(layer, "Allow local network", 13, true, new[] { new Cond { Field = COND_REMOTE_ADDR, Match = FWP_MATCH_EQUAL, Type = FWP_V6_ADDR_MASK, Ptr = am } });
                    }
                }

                foreach (string p in allowedPaths) Allow(p);

                // --- finally the catch-all block (lowest weight). Added last on purpose:
                // if anything above failed we never get here and the network stays open.
                foreach (Guid layer in AllLayers)
                    AddFilter(layer, "Block everything else", 0, false, new Cond[0]);

                Active = true;
            }
            catch
            {
                Disable();
                throw;
            }
            finally { mem.Free(); }
        }

        /// <summary>Removes every filter (closing a dynamic session deletes them all).</summary>
        public void Disable()
        {
            if (engine != IntPtr.Zero)
            {
                try { FwpmEngineClose0(engine); } catch { }
                engine = IntPtr.Zero;
            }
            appFilters.Clear();
            Active = false;
        }

        /// <summary>Lets one program through. Returns false (see AppErrors) if it could not be added.</summary>
        public bool Allow(string path)
        {
            if (engine == IntPtr.Zero || string.IsNullOrEmpty(path)) return false;
            if (appFilters.ContainsKey(path)) return true;

            IntPtr blob = IntPtr.Zero;
            var ids = new List<ulong>();
            try
            {
                uint rc = FwpmGetAppIdFromFileName0(path, out blob);
                if (rc != 0) { appErrors[path] = "0x" + rc.ToString("X8"); return false; }
                foreach (Guid layer in AllLayers)
                    ids.Add(AddFilter(layer, "Allow " + System.IO.Path.GetFileName(path), 10, true,
                        new[] { new Cond { Field = COND_APP_ID, Match = FWP_MATCH_EQUAL, Type = FWP_BYTE_BLOB_TYPE, Ptr = blob } }));
                appFilters[path] = ids;
                appErrors.Remove(path);
                return true;
            }
            catch (Exception ex)
            {
                foreach (ulong id in ids) { try { FwpmFilterDeleteById0(engine, id); } catch { } }
                appErrors[path] = ex.Message;
                return false;
            }
            finally { if (blob != IntPtr.Zero) FwpmFreeMemory0(ref blob); }
        }

        public void Disallow(string path)
        {
            List<ulong> ids;
            if (engine == IntPtr.Zero || path == null || !appFilters.TryGetValue(path, out ids)) return;
            foreach (ulong id in ids) { try { FwpmFilterDeleteById0(engine, id); } catch { } }
            appFilters.Remove(path);
        }

        public bool IsAllowedInEngine(string path) { return path != null && appFilters.ContainsKey(path); }

        // ---------- helpers ----------
        ulong AddFilter(Guid layer, string name, byte weight, bool permit, Cond[] conds)
        {
            var mem = new Mem();
            try
            {
                // FWPM_FILTER0 (x64, 200 bytes)
                IntPtr f = mem.Zero(200);
                WriteGuid(f, 0, Guid.NewGuid());                       // filterKey
                Marshal.WriteIntPtr(f, 16, mem.Str(name));             // displayData.name
                Marshal.WriteIntPtr(f, 24, mem.Str("NetTray Monitor"));// displayData.description
                WriteGuid(f, 64, layer);                               // layerKey
                WriteGuid(f, 80, SubLayerKey);                         // subLayerKey
                Marshal.WriteInt32(f, 96, FWP_UINT8);                  // weight.type
                Marshal.WriteByte(f, 104, weight);                     // weight.uint8
                Marshal.WriteInt32(f, 112, conds.Length);              // numFilterConditions
                if (conds.Length > 0)
                {
                    // FWPM_FILTER_CONDITION0 (x64, 40 bytes each)
                    IntPtr c = mem.Zero(40 * conds.Length);
                    for (int i = 0; i < conds.Length; i++)
                    {
                        IntPtr ci = c + 40 * i;
                        WriteGuid(ci, 0, conds[i].Field);
                        Marshal.WriteInt32(ci, 16, conds[i].Match);
                        Marshal.WriteInt32(ci, 24, conds[i].Type);
                        switch (conds[i].Type)
                        {
                            case FWP_UINT8: Marshal.WriteByte(ci, 32, (byte)conds[i].Scalar); break;
                            case FWP_UINT16: Marshal.WriteInt16(ci, 32, unchecked((short)conds[i].Scalar)); break;
                            case FWP_UINT32: Marshal.WriteInt32(ci, 32, unchecked((int)conds[i].Scalar)); break;
                            default: Marshal.WriteIntPtr(ci, 32, conds[i].Ptr); break;
                        }
                    }
                    Marshal.WriteIntPtr(f, 120, c);                    // filterCondition
                }
                Marshal.WriteInt32(f, 128, permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK); // action.type

                ulong id;
                Check(FwpmFilterAdd0(engine, f, IntPtr.Zero, out id), "FwpmFilterAdd0 (" + name + ")");
                return id;
            }
            finally { mem.Free(); }
        }

        static void WriteGuid(IntPtr p, int offset, Guid g)
        {
            Marshal.Copy(g.ToByteArray(), 0, p + offset, 16);
        }

        static void Check(uint rc, string what)
        {
            if (rc != 0) throw new InvalidOperationException(what + " failed: 0x" + rc.ToString("X8"));
        }

        public void Dispose() { Disable(); }

        /// <summary>Tracks unmanaged allocations for one operation.</summary>
        sealed class Mem
        {
            readonly List<IntPtr> list = new List<IntPtr>();
            public IntPtr Zero(int size)
            {
                IntPtr p = Marshal.AllocHGlobal(size);
                for (int i = 0; i < size; i++) Marshal.WriteByte(p, i, 0);
                list.Add(p);
                return p;
            }
            public IntPtr Str(string s)
            {
                IntPtr p = Marshal.StringToHGlobalUni(s);
                list.Add(p);
                return p;
            }
            public void Free()
            {
                foreach (IntPtr p in list) Marshal.FreeHGlobal(p);
                list.Clear();
            }
        }
    }
}
