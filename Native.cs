using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace WGDirect {
    public static class Native {
        [StructLayout(LayoutKind.Explicit, Size = 28)]
        private struct SockAddr {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(4)] public uint V4;
            [FieldOffset(8)] public ulong V6First;
            [FieldOffset(16)] public ulong V6Last;
            [FieldOffset(24)] public uint Scope;

            public static SockAddr From(IPAddress ip) {
                byte[] bytes = ip.GetAddressBytes();
                return bytes.Length == 4
                    ? new SockAddr { Family = 2, V4 = BitConverter.ToUInt32(bytes, 0) }
                    : new SockAddr { Family = 23, V6First = BitConverter.ToUInt64(bytes, 0),
                        V6Last = BitConverter.ToUInt64(bytes, 8), Scope = (uint)ip.ScopeId };
            }

            public IPAddress Address {
                get {
                    if (Family != 23) return new IPAddress(BitConverter.GetBytes(V4));
                    byte[] bytes = new byte[16];
                    Buffer.BlockCopy(BitConverter.GetBytes(V6First), 0, bytes, 0, 8);
                    Buffer.BlockCopy(BitConverter.GetBytes(V6Last), 0, bytes, 8, 8);
                    return new IPAddress(bytes);
                }
            }
        }

        [StructLayout(LayoutKind.Explicit, Size = 104)]
        private struct ForwardRow {
            [FieldOffset(0)] public ulong Luid;
            [FieldOffset(8)] public uint Index;
            [FieldOffset(12)] public SockAddr Destination;
            [FieldOffset(40)] public byte Length;
            [FieldOffset(44)] public SockAddr NextHop;
            [FieldOffset(84)] public uint Metric;
            [FieldOffset(88)] public uint Protocol;
        }

        public sealed class Route {
            public string Prefix;
            public IPAddress Network;
            public int Length;
            public uint Index;
            public ulong Luid;
            public string Hop;
            public uint Metric;
            public uint Protocol;
        }

        [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
        [DllImport("iphlpapi.dll")] private static extern void FreeMibTable(IntPtr table);
        [DllImport("iphlpapi.dll")] private static extern void InitializeIpForwardEntry(ref ForwardRow row);
        [DllImport("iphlpapi.dll")] private static extern uint CreateIpForwardEntry2(ref ForwardRow row);
        [DllImport("iphlpapi.dll")] private static extern uint DeleteIpForwardEntry2(ref ForwardRow row);
        [DllImport("iphlpapi.dll")] private static extern uint GetBestRoute2(IntPtr luid, uint index,
            IntPtr source, ref SockAddr destination, uint options, out ForwardRow route, out SockAddr bestSource);
        [DllImport("iphlpapi.dll")] private static extern uint GetIfEntry2(IntPtr row);
        [DllImport("iphlpapi.dll")] private static extern uint GetIpInterfaceEntry(IntPtr row);
        [StructLayout(LayoutKind.Explicit, Size = 88)]
        private struct NeighborRow {
            [FieldOffset(0)] public SockAddr Address;
            [FieldOffset(28)] public uint Index;
            [FieldOffset(40)] public ulong HardwareAddress;
            [FieldOffset(72)] public uint HardwareLength;
            [FieldOffset(76)] public uint State;
        }
        [DllImport("iphlpapi.dll")] private static extern uint GetIpNetEntry2(ref NeighborRow row);

        public static string GatewayIdentity(uint index, string address) {
            var row = new NeighborRow { Address = SockAddr.From(IPAddress.Parse(address)), Index = index };
            if (row.Address.Family == 23 && IPAddress.Parse(address).IsIPv6LinkLocal) row.Address.Scope = index;
            // Ignore unresolved neighbors and require an Ethernet-format unicast hardware address.
            if (GetIpNetEntry2(ref row) != 0 || row.HardwareLength != 6 || row.State < 2 ||
                row.HardwareAddress == 0 || (row.HardwareAddress & 1UL) != 0) return null;
            return (row.HardwareAddress & 0x0000FFFFFFFFFFFFUL).ToString("X12");
        }

        public static uint InterfaceMetric(uint index, bool ipv6) {
            IntPtr row = Marshal.AllocHGlobal(512);
            try {
                Marshal.WriteInt16(row, 0, (short)(ipv6 ? 23 : 2));
                Marshal.WriteInt64(row, 8, 0);
                Marshal.WriteInt32(row, 16, (int)index);
                return GetIpInterfaceEntry(row) == 0 ? (uint)Marshal.ReadInt32(row, 148) : 99999;
            } finally { Marshal.FreeHGlobal(row); }
        }

        public static bool IsPhysical(uint index) {
            IntPtr row = Marshal.AllocHGlobal(2048);
            try {
                Marshal.WriteInt64(row, 0, 0);
                Marshal.WriteInt32(row, 8, (int)index);
                if (GetIfEntry2(row) != 0) return false;
                int type = Marshal.ReadInt32(row, 1128);
                return (type == 6 || type == 71 || type == 62 || type == 69)
                    && (Marshal.ReadByte(row, 1152) & 1) != 0
                    && Marshal.ReadInt32(row, 1156) == 1;
            } finally { Marshal.FreeHGlobal(row); }
        }

        private static Route Convert(ForwardRow row) {
            IPAddress network = row.Destination.Address;
            return new Route { Prefix = network + "/" + row.Length, Network = network, Length = row.Length,
                Index = row.Index, Luid = row.Luid, Hop = row.NextHop.Address.ToString(),
                Metric = row.Metric, Protocol = row.Protocol };
        }

        public static Route[] Routes() {
            IntPtr table;
            uint error = GetIpForwardTable2(0, out table);
            if (error != 0) throw new Win32Exception((int)error);
            try {
                var rows = new Route[Marshal.ReadInt32(table)];
                for (int i = 0; i < rows.Length; i++) {
                    var row = (ForwardRow)Marshal.PtrToStructure(IntPtr.Add(table, 8 + i * 104), typeof(ForwardRow));
                    rows[i] = Convert(row);
                }
                return rows;
            } finally { FreeMibTable(table); }
        }

        public static Route Best(string address) {
            var destination = SockAddr.From(IPAddress.Parse(address));
            ForwardRow row;
            SockAddr source;
            return GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, ref destination, 0, out row, out source) == 0
                ? Convert(row) : null;
        }

        public static void Change(bool add, string prefix, uint index, string hop, uint metric) {
            string[] parts = prefix.Split('/');
            var row = new ForwardRow();
            InitializeIpForwardEntry(ref row);
            row.Index = index;
            row.Destination = SockAddr.From(IPAddress.Parse(parts[0]));
            row.Length = Byte.Parse(parts[1]);
            row.NextHop = SockAddr.From(IPAddress.Parse(hop));
            if (row.NextHop.Family == 23 && IPAddress.Parse(hop).IsIPv6LinkLocal) row.NextHop.Scope = index;
            row.Metric = metric;
            row.Protocol = 3;
            uint error = add ? CreateIpForwardEntry2(ref row) : DeleteIpForwardEntry2(ref row);
            if (error != 0 && (add || error != 1168)) throw new Win32Exception((int)error);
        }

        public static IPAddress Network(IPAddress address, int bits) {
            byte[] bytes = address.GetAddressBytes();
            for (int i = 0; i < bytes.Length; i++) {
                int keep = Math.Max(0, Math.Min(8, bits - i * 8));
                bytes[i] = (byte)(bytes[i] & (255 << (8 - keep)));
            }
            return new IPAddress(bytes);
        }

        public static bool Contains(IPAddress network, int bits, IPAddress address) {
            return network.AddressFamily == address.AddressFamily && network.Equals(Network(address, bits));
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void ChangeCallback(IntPtr context, IntPtr row, int notification);
        [DllImport("iphlpapi.dll")] private static extern uint NotifyRouteChange2(
            ushort family, ChangeCallback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll")] private static extern uint NotifyIpInterfaceChange(
            ushort family, ChangeCallback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll")] private static extern uint NotifyUnicastIpAddressChange(
            ushort family, ChangeCallback callback, IntPtr context, byte initial, out IntPtr handle);
        [DllImport("iphlpapi.dll")] private static extern uint CancelMibChangeNotify2(IntPtr handle);

        public sealed class Watcher : IDisposable {
            private readonly ChangeCallback routeCallback;
            private readonly ChangeCallback interfaceCallback;
            private readonly AutoResetEvent changed = new AutoResetEvent(false);
            private IntPtr routeHandle, interfaceHandle, addressHandle;

            public Watcher() {
                routeCallback = (context, row, kind) => {
                    if (row == IntPtr.Zero) return;
                    // Ignore notifications from our own host routes. The fallback timer can repair their removal.
                    int length = Marshal.ReadByte(row, 40);
                    if (length == 32 || length == 128) {
                        if (Marshal.ReadInt32(row, 84) == 7 && Marshal.ReadInt32(row, 88) == 3) return;
                    }
                    changed.Set();
                };
                interfaceCallback = (context, row, kind) => changed.Set();
                uint error = NotifyRouteChange2(0, routeCallback, IntPtr.Zero, 0, out routeHandle);
                if (error == 0) error = NotifyIpInterfaceChange(0, interfaceCallback, IntPtr.Zero, 0, out interfaceHandle);
                if (error == 0) error = NotifyUnicastIpAddressChange(0, interfaceCallback, IntPtr.Zero, 0, out addressHandle);
                if (error != 0) { Dispose(); throw new Win32Exception((int)error); }
            }

            public bool Wait(int milliseconds) { return changed.WaitOne(milliseconds); }
            public void Dispose() {
                if (routeHandle != IntPtr.Zero) CancelMibChangeNotify2(routeHandle);
                if (interfaceHandle != IntPtr.Zero) CancelMibChangeNotify2(interfaceHandle);
                if (addressHandle != IntPtr.Zero) CancelMibChangeNotify2(addressHandle);
                changed.Dispose();
            }
        }

        [DllImport("kernel32.dll")] private static extern bool QueryUnbiasedInterruptTime(out ulong ticks);
        public static long ActiveMilliseconds() {
            ulong ticks;
            if (QueryUnbiasedInterruptTime(out ticks)) return (long)(ticks / 10000);
            return (long)(Stopwatch.GetTimestamp() * (1000.0 / Stopwatch.Frequency));
        }

        public sealed class MonitorWatchdog : IDisposable {
            private readonly Timer timer;
            private readonly string log;
            private readonly int timeout;
            private long lastProgress;
            private volatile string stage;

            public MonitorWatchdog(string logPath, int timeoutMilliseconds) {
                log = logPath;
                timeout = timeoutMilliseconds;
                Progress("starting monitor");
                timer = new Timer(Check, null, 2000, 2000);
            }

            public void Progress(string currentStage) {
                stage = currentStage;
                Interlocked.Exchange(ref lastProgress, ActiveMilliseconds());
            }

            private void Check(object ignored) {
                if (ActiveMilliseconds() - Interlocked.Read(ref lastProgress) < timeout) return;
                try { File.AppendAllText(log, DateTime.UtcNow.ToString("O") + " Monitor stalled while " + stage + ". Restarting." + Environment.NewLine); }
                catch (IOException) {}
                catch (UnauthorizedAccessException) {}
                Environment.Exit(1);
            }

            public void Dispose() { timer.Dispose(); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits {
            public long ProcessTime, JobTime;
            public uint Flags;
            public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
            public uint ActiveProcesses;
            public UIntPtr Affinity;
            public uint Priority, Scheduling;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedJobLimits {
            public JobLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(
            IntPtr job, int infoClass, ref ExtendedJobLimits limits, uint length);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

        public sealed class MonitorChild : IDisposable {
            private IntPtr job;
            private Process process;

            public MonitorChild(ProcessStartInfo command) {
                job = CreateJobObject(IntPtr.Zero, null);
                if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    var limits = new ExtendedJobLimits { Basic = new JobLimits { Flags = 0x2000 } }; // Kill on job close.
                    if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedJobLimits))))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    process = Process.Start(command);
                    if (!AssignProcessToJobObject(job, process.Handle)) {
                        int error = Marshal.GetLastWin32Error();
                        if (!process.WaitForExit(200)) {
                            try { process.Kill(); }
                            catch (Win32Exception) { if (!process.WaitForExit(200)) throw; }
                            throw new Win32Exception(error);
                        }
                    }
                } catch {
                    Dispose();
                    throw;
                }
            }

            public bool HasExited { get { return process.WaitForExit(0); } }

            public void Dispose() {
                if (job != IntPtr.Zero) { CloseHandle(job); job = IntPtr.Zero; }
                if (process != null) { process.Dispose(); process = null; }
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DnsRequest {
            public uint Version;
            public IntPtr Name;
            public ushort Type;
            public ulong Options;
            public IntPtr Servers;
            public uint InterfaceIndex;
            public IntPtr Callback, Context;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct DnsResult {
            public uint Version, Status;
            public ulong Options;
            public IntPtr Records, Reserved;
        }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void DnsCompletion(IntPtr context, IntPtr result);
        private static readonly DnsCompletion QueryCompleted = (context, result) =>
            ((PendingDnsQuery)GCHandle.FromIntPtr(context).Target).Complete();
        private static readonly IntPtr DnsCallback = Marshal.GetFunctionPointerForDelegate(QueryCompleted);
        [DllImport("dnsapi.dll")] private static extern int DnsQueryEx(ref DnsRequest request, IntPtr result, IntPtr cancel);
        [DllImport("dnsapi.dll")] private static extern int DnsCancelQuery(IntPtr cancel);
        [DllImport("dnsapi.dll")] private static extern void DnsRecordListFree(IntPtr records, int freeType);

        public sealed class DnsRecord {
            public string Name, Value;
            public int Type, Ttl;
        }
        public sealed class DnsAnswer {
            public int Status;
            public DnsRecord[] Records;
        }
        private sealed class PendingDnsQuery {
            public readonly IntPtr Name, Result, Cancel;
            public readonly ManualResetEvent Finished = new ManualResetEvent(false);
            public readonly GCHandle Context;
            private int references = 2; // Caller and completion callback.

            public PendingDnsQuery(string hostname) {
                Name = Marshal.StringToHGlobalUni(hostname);
                Result = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(DnsResult)));
                Cancel = Marshal.AllocHGlobal(32);
                Marshal.StructureToPtr(new DnsResult { Version = 1 }, Result, false);
                Marshal.Copy(new byte[32], 0, Cancel, 32);
                Context = GCHandle.Alloc(this);
            }

            public DnsResult ReadResult() { return (DnsResult)Marshal.PtrToStructure(Result, typeof(DnsResult)); }

            public void Complete() {
                try { Finished.Set(); }
                finally { Release(); }
            }

            public void Release() {
                if (Interlocked.Decrement(ref references) != 0) return;
                IntPtr records = ReadResult().Records;
                if (records != IntPtr.Zero) DnsRecordListFree(records, 1);
                Context.Free();
                Finished.Dispose();
                Marshal.FreeHGlobal(Cancel);
                Marshal.FreeHGlobal(Result);
                Marshal.FreeHGlobal(Name);
            }
        }

        private static DnsAnswer Query(string hostname, ushort type, uint index, int timeout) {
            const int pending = 9506;
            const int timedOut = 1460;
            var query = new PendingDnsQuery(hostname);
            bool callbackExpected = false;
            try {
                var request = new DnsRequest { Version = 1, Name = query.Name, Type = type, InterfaceIndex = index,
                    Options = index == 0 ? 0x8A0UL : 0x9E8UL, Callback = DnsCallback, Context = GCHandle.ToIntPtr(query.Context) };
                int status = DnsQueryEx(ref request, query.Result, query.Cancel);
                callbackExpected = status == pending;
                if (callbackExpected && !query.Finished.WaitOne(timeout)) {
                    DnsCancelQuery(query.Cancel);
                    // Even if Windows delays cancellation, the callback retains the native buffers.
                    return new DnsAnswer { Status = timedOut, Records = new DnsRecord[0] };
                }
                DnsResult result = query.ReadResult();
                return ReadDnsAnswer(callbackExpected ? (int)result.Status : status, result.Records);
            } finally {
                if (!callbackExpected) query.Release();
                query.Release();
            }
        }

        private static DnsAnswer ReadDnsAnswer(int status, IntPtr recordsHead) {
            var records = new List<DnsRecord>();
            if (status == 0) {
                for (IntPtr record = recordsHead; record != IntPtr.Zero; record = Marshal.ReadIntPtr(record)) {
                    int recordType = Marshal.ReadInt16(record, 16);
                    if (recordType != 1 && recordType != 5 && recordType != 28) continue;
                    if ((Marshal.ReadInt32(record, 20) & 3) != 1) continue; // Answer section only.
                    string value;
                    if (recordType == 5) value = Marshal.PtrToStringUni(Marshal.ReadIntPtr(record, 32));
                    else {
                        byte[] bytes = new byte[recordType == 1 ? 4 : 16];
                        Marshal.Copy(IntPtr.Add(record, 32), bytes, 0, bytes.Length);
                        value = new IPAddress(bytes).ToString();
                    }
                    records.Add(new DnsRecord { Name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(record, 8)),
                        Value = value, Type = recordType, Ttl = Marshal.ReadInt32(record, 24) });
                }
            }
            return new DnsAnswer { Status = status, Records = records.ToArray() };
        }

        public sealed class Resolution {
            public string Name;
            public int Type, Status, Ttl;
            public string[] Addresses, Aliases;
        }
        private static Resolution Resolve(string name, int type, uint index) {
            var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var aliases = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { name };
            string current = name;
            int status = 9501, ttl = Int32.MaxValue;
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            for (int query = 0; query < 8; query++) {
                int remaining = 3000 - (int)elapsed.ElapsedMilliseconds;
                if (remaining <= 0) { status = 1460; break; }
                DnsAnswer answer = Query(current + ".", (ushort)type, index, remaining);
                status = answer.Status;
                if (status != 0) break;
                string queried = current;
                for (int step = 0; step < 8; step++) {
                    string canonical = null;
                    foreach (DnsRecord record in answer.Records) {
                        if (!String.Equals(record.Name.TrimEnd('.'), current, StringComparison.OrdinalIgnoreCase)) continue;
                        if (record.Type == type) {
                            addresses.Add(record.Value);
                            ttl = Math.Min(ttl, record.Ttl);
                        } else if (record.Type == 5) {
                            canonical = record.Value.TrimEnd('.');
                            ttl = Math.Min(ttl, record.Ttl);
                        }
                    }
                    if (addresses.Count > 0 || canonical == null) break;
                    if (!seen.Add(canonical)) { status = 9502; break; }
                    aliases.Add(canonical);
                    current = canonical;
                }
                if (addresses.Count > 0 || current == queried || status != 0) break;
            }
            return new Resolution { Name = name, Type = type, Status = status,
                Ttl = ttl == Int32.MaxValue ? 0 : ttl, Addresses = new List<string>(addresses).ToArray(), Aliases = aliases.ToArray() };
        }

        public static Resolution[] ResolveMany(string[] names, uint index) {
            var answers = new Resolution[names.Length * 2];
            // Keep slow DNS replies from serializing the refresh across the whole list.
            Parallel.For(0, answers.Length, new ParallelOptions { MaxDegreeOfParallelism = 24 },
                i => answers[i] = Resolve(names[i / 2], i % 2 == 0 ? 1 : 28, index));
            return answers;
        }

        public static string Probe(string address, int port, int milliseconds) {
            IPAddress ip = IPAddress.Parse(address);
            using (var client = new TcpClient(ip.AddressFamily)) {
                try {
                    var task = client.ConnectAsync(ip, port);
                    if (!task.Wait(milliseconds)) return "timeout";
                    return "open (" + ((IPEndPoint)client.Client.LocalEndPoint).Address + ")";
                } catch (Exception error) {
                    var socket = error.GetBaseException() as SocketException;
                    return socket == null ? error.GetBaseException().GetType().Name : socket.SocketErrorCode.ToString();
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)] private struct Blob {
            public int Size;
            public IntPtr Data;
        }
        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CryptProtectData(ref Blob input, string description, IntPtr entropy,
            IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CryptUnprotectData(ref Blob input, out IntPtr description, IntPtr entropy,
            IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);

        public static byte[] WireGuardBlob(byte[] data, string name, bool encrypt) {
            var pin = GCHandle.Alloc(data, GCHandleType.Pinned);
            var input = new Blob { Size = data.Length, Data = pin.AddrOfPinnedObject() };
            Blob output = new Blob();
            IntPtr description = IntPtr.Zero;
            try {
                bool success = encrypt
                    ? CryptProtectData(ref input, name, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)
                    : CryptUnprotectData(ref input, out description, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
                if (!success) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!encrypt && Marshal.PtrToStringUni(description) != name)
                    throw new InvalidOperationException("WireGuard configuration name does not match the DPAPI description.");
                var bytes = new byte[output.Size];
                Marshal.Copy(output.Data, bytes, 0, bytes.Length);
                return bytes;
            } finally {
                pin.Free();
                if (description != IntPtr.Zero) LocalFree(description);
                if (output.Data != IntPtr.Zero) {
                    if (!encrypt) for (int i = 0; i < output.Size; i++) Marshal.WriteByte(output.Data, i, 0);
                    LocalFree(output.Data);
                }
            }
        }
    }
}
