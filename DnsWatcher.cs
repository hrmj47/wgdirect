using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

namespace WGDirect
{
    // Real-time Windows DNS Client tracing for the x64 installer. No trace file is created.
    public sealed class DnsWatcher : IDisposable
    {
        private static readonly Guid Provider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        private const string SessionName = "WGDirect-DNS-77ee90fd";
        private const int PropertiesSize = 120;
        private const uint StopTrace = 1;
        private const ulong InvalidTrace = ulong.MaxValue;
        private readonly ConcurrentDictionary<string, Answer> pending =
            new ConcurrentDictionary<string, Answer>(StringComparer.OrdinalIgnoreCase);
        private volatile string[] suffixes;
        private volatile CommunityDomains community;
        private readonly EventCallback callback;
        private readonly Thread consumer;
        private ulong session;
        private ulong trace = InvalidTrace;
        private IntPtr logger;

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void EventCallback(IntPtr record);

        // Offsets from the x64 Windows SDK EVENT_TRACE_LOGFILEW layout.
        [StructLayout(LayoutKind.Explicit, Size = 448)]
        private struct TraceLog
        {
            [FieldOffset(8)] public IntPtr LoggerName;
            [FieldOffset(28)] public uint ProcessTraceMode;
            [FieldOffset(424)] public IntPtr RecordCallback;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint StartTraceW(out ulong handle, string name, IntPtr properties);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint code);
        [DllImport("advapi32.dll")]
        private static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint code,
            byte level, ulong anyKeyword, ulong allKeyword, uint timeout, IntPtr parameters);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern ulong OpenTraceW(ref TraceLog log);
        [DllImport("advapi32.dll")]
        private static extern uint ProcessTrace(ulong[] handles, uint count, IntPtr start, IntPtr end);
        [DllImport("advapi32.dll")]
        private static extern uint CloseTrace(ulong handle);

        public sealed class Answer
        {
            public string Name { get; private set; }
            public int Type { get; private set; }
            public string[] Addresses { get; private set; }

            internal Answer(string name, int type, string[] addresses)
            {
                Name = name;
                Type = type;
                Addresses = addresses;
            }
        }

        public DnsWatcher(string[] watchedSuffixes)
        {
            suffixes = watchedSuffixes;
            callback = Receive;
            IntPtr properties = NewProperties();
            try
            {
                uint status = StartTraceW(out session, SessionName, properties);
                if (status == 183)
                {
                    // The monitor already holds its single-instance lock. Recover its orphaned session.
                    ControlTraceW(0, SessionName, properties, StopTrace);
                    Marshal.FreeHGlobal(properties);
                    properties = IntPtr.Zero;
                    properties = NewProperties();
                    status = StartTraceW(out session, SessionName, properties);
                }
                if (status != 0)
                {
                    session = 0;
                    throw new Win32Exception((int)status);
                }
                logger = Marshal.StringToHGlobalUni(SessionName);
                var log = new TraceLog
                {
                    LoggerName = logger,
                    ProcessTraceMode = 0x10000100, // Real-time event records
                    RecordCallback = Marshal.GetFunctionPointerForDelegate(callback)
                };
                trace = OpenTraceW(ref log);
                if (trace == InvalidTrace)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                Guid provider = Provider;
                status = EnableTraceEx2(session, ref provider, 1, 5, 0, 0, 0, IntPtr.Zero);
                if (status != 0)
                    throw new Win32Exception((int)status);
                ulong handle = trace;
                consumer = new Thread(() => ProcessTrace(new[] { handle }, 1, IntPtr.Zero, IntPtr.Zero));
                consumer.IsBackground = true;
                consumer.Start();
            }
            catch
            {
                Dispose();
                throw;
            }
            finally
            {
                if (properties != IntPtr.Zero) Marshal.FreeHGlobal(properties);
            }
        }

        private static IntPtr NewProperties()
        {
            int size = PropertiesSize + 2 * (SessionName.Length + 1);
            IntPtr properties = Marshal.AllocHGlobal(size);
            Marshal.Copy(new byte[size], 0, properties, size);
            Marshal.WriteInt32(properties, 0, size);
            Marshal.WriteInt32(properties, 40, 1); // Wnode.ClientContext uses QPC
            Marshal.WriteInt32(properties, 44, 0x00020000); // WNODE_FLAG_TRACED_GUID
            Marshal.WriteInt32(properties, 48, 16); // Buffer size in KB
            Marshal.WriteInt32(properties, 64, 0x10000100); // Real-time, shared buffers
            Marshal.WriteInt32(properties, 68, 1); // Flush interval in seconds
            Marshal.WriteInt32(properties, 116, PropertiesSize);
            return properties;
        }

        public bool IsRunning { get { return consumer != null && consumer.IsAlive; } }

        public void Watch(string[] watchedSuffixes) { suffixes = watchedSuffixes; }

        public void WatchCommunity(CommunityDomains matcher) { community = matcher; }

        public static bool Matches(string name, string[] watchedSuffixes)
        {
            if (String.IsNullOrEmpty(name)) return false;
            foreach (string suffix in watchedSuffixes)
                if (name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public Answer[] Drain()
        {
            var answers = new List<Answer>();
            foreach (string key in pending.Keys)
            {
                Answer answer;
                if (pending.TryRemove(key, out answer)) answers.Add(answer);
            }
            return answers.ToArray();
        }

        public static void StopOrphan()
        {
            IntPtr properties = NewProperties();
            try { ControlTraceW(0, SessionName, properties, StopTrace); }
            finally { Marshal.FreeHGlobal(properties); }
        }

        private void Receive(IntPtr record)
        {
            // EVENT_RECORD.EventHeader.EventDescriptor.Id and Version.
            if (Marshal.ReadInt16(record, 40) != 3008 || Marshal.ReadByte(record, 42) != 0) return;
            IntPtr data = Marshal.ReadIntPtr(record, 96);
            int length = (ushort)Marshal.ReadInt16(record, 86);
            if (data == IntPtr.Zero || length < 20) return;
            int offset = 0;
            string raw = ReadString(data, length, ref offset);
            if (String.IsNullOrEmpty(raw) || raw.Length > 254 || length - offset < 18) return;
            string name;
            try { name = new IdnMapping().GetAscii(raw.TrimEnd('.')).ToLowerInvariant(); }
            catch (ArgumentException) { return; }
            var currentCommunity = community;
            if (!Matches(name, suffixes) && (currentCommunity == null || !currentCommunity.Matches(name))) return;

            // Event 3008 v0 is a packed QueryType, QueryOptions, QueryStatus, and QueryResults.
            int type = Marshal.ReadInt32(data, offset);
            if ((type != 1 && type != 28) || Marshal.ReadInt32(data, offset + 12) != 0) return;
            offset += 16;
            string result = ReadString(data, length, ref offset);
            if (String.IsNullOrEmpty(result)) return;
            var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddressFamily family = type == 1 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
            foreach (string part in result.Split(';'))
            {
                string value = part.Trim();
                IPAddress ip;
                if ((value.Contains(".") || value.Contains(":")) && IPAddress.TryParse(value, out ip) &&
                    ip.AddressFamily == family)
                    addresses.Add(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString());
            }
            if (addresses.Count > 0 && pending.Count < 2048)
                pending[name + "/" + type] = new Answer(name, type, new List<string>(addresses).ToArray());
        }

        private static string ReadString(IntPtr data, int length, ref int offset)
        {
            for (int end = offset; end + 1 < length; end += 2)
            {
                if (Marshal.ReadInt16(data, end) != 0) continue;
                string value = Marshal.PtrToStringUni(IntPtr.Add(data, offset), (end - offset) / 2);
                offset = end + 2;
                return value;
            }
            return null;
        }

        public void Dispose()
        {
            if (session != 0)
            {
                IntPtr properties = NewProperties();
                try { ControlTraceW(session, SessionName, properties, StopTrace); }
                finally { Marshal.FreeHGlobal(properties); }
                session = 0;
            }
            if (trace != InvalidTrace)
            {
                CloseTrace(trace);
                trace = InvalidTrace;
            }
            if (consumer != null && consumer.IsAlive) consumer.Join(2000);
            if (logger != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(logger);
                logger = IntPtr.Zero;
            }
        }
    }
}
