using System;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

public static class EnvGuardTunFirewall
{
    private static readonly Guid SublayerKey = new Guid("eed87075-a1d2-426c-9d89-3fb756ca3cc1");
    private static readonly Guid AppIdKey = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid FlagsKey = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid NextHopKey = new Guid("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private static readonly Guid[] ConnectLayers = {
        new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
    };
    private const uint SublayerNotFound = 0x80320007;
    private const uint Permit = 0x1002;
    private const uint Block = 0x1001;
    private const uint Equal = 0;
    private const uint FlagsAllSet = 6;
    private const uint LoopbackFlag = 1;
    private const uint Uint8 = 1, Uint32 = 3, Uint64 = 4, ByteBlob = 12;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DisplayData { public string Name, Description; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public uint Size; public IntPtr Data; }

    [StructLayout(LayoutKind.Explicit)]
    private struct ValueData
    {
        [FieldOffset(0)] public byte Byte;
        [FieldOffset(0)] public uint Uint;
        [FieldOffset(0)] public IntPtr Pointer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Value { public uint Type; public ValueData Data; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Condition { public Guid Key; public uint Match; public Value Value; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Action { public uint Type; public Guid Key; }

    [StructLayout(LayoutKind.Explicit)]
    private struct FilterContext
    {
        [FieldOffset(0)] public ulong Raw;
        [FieldOffset(0)] public Guid ProviderContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Filter
    {
        public Guid Key;
        public DisplayData Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public Guid Layer, Sublayer;
        public Value Weight;
        public uint ConditionCount;
        public IntPtr Conditions;
        public Action Action;
        public FilterContext Context;
        public IntPtr Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Sublayer
    {
        public Guid Key;
        public DisplayData Display;
        public uint Flags;
        public IntPtr Provider;
        public Blob ProviderData;
        public ushort Weight;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr sublayer);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer sublayer, IntPtr security);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr appId);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr enumeration);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr enumeration, uint limit, out IntPtr entries, out uint count);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr enumeration);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr pointer);
    [DllImport("iphlpapi.dll")]
    private static extern uint GetBestInterface(uint address, out uint index);
    [DllImport("iphlpapi.dll")]
    private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

    public static void Update(string[] programs, string[] probeTargets, string tunPattern)
    {
        bool install = programs != null && programs.Length > 0;
        ulong luid = install ? VerifiedTunLuid(probeTargets, tunPattern) : 0;
        IntPtr engine;
        Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
        try
        {
            Check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            try
            {
                var key = SublayerKey;
                IntPtr existing;
                uint result = FwpmSubLayerGetByKey0(engine, ref key, out existing);
                if (result == 0)
                {
                    FwpmFreeMemory0(ref existing);
                    DeleteOwnedFilters(engine);
                    if (!install) Check(FwpmSubLayerDeleteByKey0(engine, ref key), "FwpmSubLayerDeleteByKey0");
                }
                else if (result == SublayerNotFound)
                {
                    if (install)
                    {
                        var sublayer = new Sublayer { Key = key, Weight = 0x7fff, Display = new DisplayData { Name = "EnvGuardCC TUN guard" } };
                        Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "FwpmSubLayerAdd0");
                    }
                }
                else Check(result, "FwpmSubLayerGetByKey0");

                if (install)
                {
                    foreach (string program in programs) AddProgram(engine, program, luid);
                    if (VerifiedTunLuid(probeTargets, tunPattern) != luid)
                        throw new InvalidOperationException("The TUN interface changed while installing the firewall policy.");
                }
                Check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            }
            catch
            {
                FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally { FwpmEngineClose0(engine); }
    }

    private static ulong VerifiedTunLuid(string[] probeTargets, string tunPattern)
    {
        uint index = 0;
        foreach (string target in probeTargets)
        {
            uint currentIndex;
            uint address = BitConverter.ToUInt32(IPAddress.Parse(target).GetAddressBytes(), 0);
            Check(GetBestInterface(address, out currentIndex), "GetBestInterface");
            if (currentIndex == 0 || (index != 0 && index != currentIndex))
                throw new InvalidOperationException("Public routes must use a single verified TUN interface.");
            index = currentIndex;
        }
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up ||
                !Regex.IsMatch(adapter.Name + " " + adapter.Description, tunPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) continue;
            IPv4InterfaceProperties properties;
            try { properties = adapter.GetIPProperties().GetIPv4Properties(); }
            catch (NetworkInformationException) { continue; }
            catch (PlatformNotSupportedException) { continue; }
            if (properties == null || properties.Index != index) continue;
            ulong luid;
            Check(ConvertInterfaceIndexToLuid(index, out luid), "ConvertInterfaceIndexToLuid");
            if (luid != 0) return luid;
        }
        throw new InvalidOperationException("Public routes do not use an active TUN interface.");
    }

    private static void AddProgram(IntPtr engine, string program, ulong luid)
    {
        IntPtr appId;
        Check(FwpmGetAppIdFromFileName0(program, out appId), "FwpmGetAppIdFromFileName0: " + program);
        IntPtr nextHop = IntPtr.Zero;
        try
        {
            nextHop = Marshal.AllocHGlobal(sizeof(ulong));
            Marshal.WriteInt64(nextHop, unchecked((long)luid));
            var app = new Condition { Key = AppIdKey, Match = Equal, Value = new Value { Type = ByteBlob, Data = new ValueData { Pointer = appId } } };
            var tun = new Condition { Key = NextHopKey, Match = Equal, Value = new Value { Type = Uint64, Data = new ValueData { Pointer = nextHop } } };
            var loopback = new Condition { Key = FlagsKey, Match = FlagsAllSet, Value = new Value { Type = Uint32, Data = new ValueData { Uint = LoopbackFlag } } };
            foreach (Guid layer in ConnectLayers)
            {
                // A missing next hop still falls through to the application block.
                AddFilter(engine, layer, Permit, 15, new[] { app, tun });
                AddFilter(engine, layer, Permit, 15, new[] { app, loopback });
                AddFilter(engine, layer, Block, 1, new[] { app });
            }
        }
        finally
        {
            if (nextHop != IntPtr.Zero) Marshal.FreeHGlobal(nextHop);
            FwpmFreeMemory0(ref appId);
        }
    }

    private static void AddFilter(IntPtr engine, Guid layer, uint action, byte weight, Condition[] conditions)
    {
        var storage = GCHandle.Alloc(conditions, GCHandleType.Pinned);
        try
        {
            var filter = new Filter
            {
                Display = new DisplayData { Name = action == Permit ? "EnvGuardCC verified TUN" : "EnvGuardCC block non-TUN egress" },
                Layer = layer,
                Sublayer = SublayerKey,
                Weight = new Value { Type = Uint8, Data = new ValueData { Byte = weight } },
                ConditionCount = (uint)conditions.Length,
                Conditions = storage.AddrOfPinnedObject(),
                Action = new Action { Type = action },
            };
            ulong id;
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out id), "FwpmFilterAdd0");
        }
        finally { storage.Free(); }
    }

    private static void DeleteOwnedFilters(IntPtr engine)
    {
        IntPtr enumeration;
        Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out enumeration), "FwpmFilterCreateEnumHandle0");
        try
        {
            uint count;
            do
            {
                IntPtr entries;
                Check(FwpmFilterEnum0(engine, enumeration, 128, out entries, out count), "FwpmFilterEnum0");
                try
                {
                    for (int i = 0; i < count; i++)
                    {
                        var filter = (Filter)Marshal.PtrToStructure(Marshal.ReadIntPtr(entries, i * IntPtr.Size), typeof(Filter));
                        if (filter.Sublayer == SublayerKey)
                            Check(FwpmFilterDeleteById0(engine, filter.Id), "FwpmFilterDeleteById0");
                    }
                }
                finally { if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries); }
            } while (count != 0);
        }
        finally { FwpmFilterDestroyEnumHandle0(engine, enumeration); }
    }

    private static void Check(uint code, string operation)
    {
        if (code != 0) throw new InvalidOperationException(operation + " failed (0x" + code.ToString("X8") + ").");
    }
}
