// NetTray Monitor
// Copyright (c) 2026 Mohammad Haqqi
// Licensed under the MIT License. See LICENSE in the project root.

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;

namespace NetTrayMonitor
{
    /// <summary>
    /// Real-time kernel ETW session for TCP/IP and UDP/IP events.
    /// Each send/receive event carries the owning process id and the payload size,
    /// which gives per-process upload/download without any driver.
    /// Requires administrator rights.
    /// </summary>
    internal sealed class EtwNetTracer : IDisposable
    {
        public delegate void PacketHandler(int pid, int size, bool received);
        public event PacketHandler Packet;

        const string PrivateSessionName = "NetTrayMonitor-Kernel";
        const string NtKernelLoggerName = "NT Kernel Logger";
        static readonly Guid SystemTraceControlGuid = new Guid("9e814aad-3204-11d2-9a82-006008a86939");

        // Classic kernel event classes (first DWORD of the GUID is enough to tell them apart)
        const uint TcpIpGuidData1 = 0x9a280ac0; // {9a280ac0-c8e0-11d1-84e2-00c04fb998a2}
        const uint UdpIpGuidData1 = 0xbf3a50c5; // {bf3a50c5-a9c9-4988-a005-2df0b7c80f80}

        const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
        const uint EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000;
        const uint EVENT_TRACE_FLAG_NETWORK_TCPIP = 0x00010000;
        const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
        const uint EVENT_TRACE_CONTROL_STOP = 1;
        const int ERROR_ALREADY_EXISTS = 183;
        const ulong INVALID_TRACE_HANDLE = 0xFFFFFFFFFFFFFFFF;

        // x64 layouts
        const int PropsSize = 120;          // sizeof(EVENT_TRACE_PROPERTIES)
        const int LogfileSize = 448;        // sizeof(EVENT_TRACE_LOGFILEW)

        string sessionName;
        ulong sessionHandle;
        ulong traceHandle = INVALID_TRACE_HANDLE;
        IntPtr loggerNamePtr = IntPtr.Zero;
        IntPtr logfileBuf = IntPtr.Zero;
        Thread thread;
        Native.EventRecordCallback callback; // keep alive (GC)

        public bool UsingKernelLogger { get; private set; }
        public bool Running { get; private set; }

        public void Start(bool useNtKernelLogger)
        {
            if (Running) Stop();
            if (IntPtr.Size != 8) throw new PlatformNotSupportedException("64-bit Windows is required.");

            UsingKernelLogger = useNtKernelLogger;
            sessionName = useNtKernelLogger ? NtKernelLoggerName : PrivateSessionName;

            StartSession();
            OpenAndProcess();
            Running = true;
        }

        IntPtr BuildProperties()
        {
            int nameBytes = (sessionName.Length + 1) * 2;
            int total = PropsSize + nameBytes + 1024 * 2; // room for logger name + (unused) logfile name
            IntPtr p = Marshal.AllocHGlobal(total);
            for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);

            // WNODE_HEADER
            Marshal.WriteInt32(p, 0, total);                                  // BufferSize
            Guid g = UsingKernelLogger ? SystemTraceControlGuid : Guid.NewGuid();
            Marshal.Copy(g.ToByteArray(), 0, p + 24, 16);                     // Guid
            Marshal.WriteInt32(p, 40, 1);                                     // ClientContext = QPC
            Marshal.WriteInt32(p, 44, unchecked((int)WNODE_FLAG_TRACED_GUID));// Flags

            // EVENT_TRACE_PROPERTIES
            Marshal.WriteInt32(p, 48, 64);                                    // BufferSize (KB)
            uint mode = EVENT_TRACE_REAL_TIME_MODE;
            if (!UsingKernelLogger) mode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;   // Windows 8+
            Marshal.WriteInt32(p, 64, unchecked((int)mode));                  // LogFileMode
            Marshal.WriteInt32(p, 68, 1);                                     // FlushTimer = 1s
            Marshal.WriteInt32(p, 72, unchecked((int)EVENT_TRACE_FLAG_NETWORK_TCPIP)); // EnableFlags
            Marshal.WriteInt32(p, 112, 0);                                    // LogFileNameOffset
            Marshal.WriteInt32(p, 116, PropsSize);                            // LoggerNameOffset
            return p;
        }

        void StartSession()
        {
            IntPtr props = BuildProperties();
            try
            {
                int rc = Native.StartTrace(out sessionHandle, sessionName, props);
                if (rc == ERROR_ALREADY_EXISTS)
                {
                    // Left over from a previous run (e.g. crash): stop it and start again.
                    Marshal.FreeHGlobal(props);
                    props = BuildProperties();
                    Native.ControlTrace(0, sessionName, props, EVENT_TRACE_CONTROL_STOP);
                    Marshal.FreeHGlobal(props);
                    props = BuildProperties();
                    rc = Native.StartTrace(out sessionHandle, sessionName, props);
                }
                if (rc != 0) throw new Win32Exception(rc);
            }
            finally { Marshal.FreeHGlobal(props); }
        }

        void OpenAndProcess()
        {
            callback = OnEvent;
            loggerNamePtr = Marshal.StringToHGlobalUni(sessionName);
            logfileBuf = Marshal.AllocHGlobal(LogfileSize);
            for (int i = 0; i < LogfileSize; i++) Marshal.WriteByte(logfileBuf, i, 0);

            Marshal.WriteIntPtr(logfileBuf, 8, loggerNamePtr);                                     // LoggerName
            Marshal.WriteInt32(logfileBuf, 28, unchecked((int)(PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD)));
            Marshal.WriteIntPtr(logfileBuf, 424, Marshal.GetFunctionPointerForDelegate(callback)); // EventRecordCallback

            traceHandle = Native.OpenTrace(logfileBuf);
            if (traceHandle == INVALID_TRACE_HANDLE)
            {
                int err = Marshal.GetLastWin32Error();
                StopSession();
                throw new Win32Exception(err);
            }

            ulong h = traceHandle;
            thread = new Thread(() =>
            {
                try { Native.ProcessTrace(new[] { h }, 1, IntPtr.Zero, IntPtr.Zero); }
                catch { }
            });
            thread.IsBackground = true;
            thread.Name = "ETW network consumer";
            thread.Start();
        }

        void OnEvent(IntPtr rec)
        {
            try
            {
                uint data1 = unchecked((uint)Marshal.ReadInt32(rec, 24));     // EventHeader.ProviderId.Data1
                bool tcp = data1 == TcpIpGuidData1;
                if (!tcp && data1 != UdpIpGuidData1) return;

                byte opcode = Marshal.ReadByte(rec, 45);                       // EventHeader.EventDescriptor.Opcode
                bool received, v6;
                switch (opcode)
                {
                    case 10: received = false; v6 = false; break;              // Send
                    case 11: received = true; v6 = false; break;               // Recv
                    case 26: received = false; v6 = true; break;               // SendIPV6
                    case 27: received = true; v6 = true; break;                // RecvIPV6
                    default: return;
                }

                int len = (ushort)Marshal.ReadInt16(rec, 86);                  // UserDataLength
                IntPtr data = Marshal.ReadIntPtr(rec, 96);                     // UserData
                if (data == IntPtr.Zero || len < 8) return;

                int pid = Marshal.ReadInt32(data, 0);
                int size = Marshal.ReadInt32(data, 4);
                if (size <= 0) return;

                // Skip loopback (127.x.x.x / ::1): it never touches the network.
                if (!v6)
                {
                    if (len >= 16 && (Marshal.ReadByte(data, 8) == 127 || Marshal.ReadByte(data, 12) == 127)) return;
                }
                else if (len >= 40)
                {
                    if (IsV6Loopback(data, 8) || IsV6Loopback(data, 24)) return;
                }

                var h = Packet;
                if (h != null) h(pid, size, received);
            }
            catch { }
        }

        static bool IsV6Loopback(IntPtr data, int offset)
        {
            for (int i = 0; i < 15; i++) if (Marshal.ReadByte(data, offset + i) != 0) return false;
            return Marshal.ReadByte(data, offset + 15) == 1;
        }

        void StopSession()
        {
            if (sessionName == null) return;
            IntPtr props = BuildProperties();
            try { Native.ControlTrace(0, sessionName, props, EVENT_TRACE_CONTROL_STOP); }
            catch { }
            finally { Marshal.FreeHGlobal(props); }
        }

        public void Stop()
        {
            if (!Running && traceHandle == INVALID_TRACE_HANDLE) return;
            StopSession();
            if (traceHandle != INVALID_TRACE_HANDLE)
            {
                try { Native.CloseTrace(traceHandle); } catch { }
                traceHandle = INVALID_TRACE_HANDLE;
            }
            if (thread != null) { thread.Join(3000); thread = null; }
            if (logfileBuf != IntPtr.Zero) { Marshal.FreeHGlobal(logfileBuf); logfileBuf = IntPtr.Zero; }
            if (loggerNamePtr != IntPtr.Zero) { Marshal.FreeHGlobal(loggerNamePtr); loggerNamePtr = IntPtr.Zero; }
            Running = false;
        }

        public void Dispose() { Stop(); }
    }
}
