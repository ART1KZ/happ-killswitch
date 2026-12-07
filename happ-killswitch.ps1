<#
  happ-killswitch.ps1 - постоянный kill switch для Happ (xray TUN) на Windows.

  Ставит собственные постоянные фильтры WFP (как Mullvad/WireGuard), которые не зависят
  от Happ: живут после падения xray, выхода Happ и перезагрузки.

  Разрешено:
    - всё, что идёт через туннель (адаптер Wintun, IfType 53);
    - ядра Happ (happd, xray, sing-box, tun2proxy) напрямую, но только под SYSTEM, как их запускает служба Happ;
    - окно Happ и его утилиты (Happ, happ-tcping, happ-diag) напрямую под любым пользователем;
    - loopback, локальная сеть (10/8, 172.16/12, 192.168/16, 169.254/16, multicast), ответы DHCP.
  Всё остальное, входящее и исходящее, IPv4 и IPv6, блокируется.

  Команды (после install.ps1 доступна команда killswitch в PowerShell 7;
  права администратора скрипт запросит сам):
    killswitch            состояние
    killswitch on         включить
    killswitch off        выключить (интернет без VPN снова работает)
    killswitch simulate   проверка: убивает xray как при падении и смотрит, что интернет закрыт
  Без команды killswitch:
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\HappKillSwitch\happ-killswitch.ps1 status

  Папку Happ скрипт находит по службе HappService, иначе берёт C:\Program Files\FlyFrogLLC\Happ.
#>
param(
  [Parameter(Position = 0)]
  [ValidateSet('on', 'off', 'status', 'simulate')]
  [string]$Command = 'status'
)

$ErrorActionPreference = 'Stop'

# No override by environment variable: a user-level HAPP_DIR would be inherited by the elevated "on"
# and let any program running as the user whitelist its own executables.
function Find-HappDir {
  $svc = Get-CimInstance Win32_Service -Filter "Name='HappService'" -ErrorAction SilentlyContinue
  if ($svc -and $svc.PathName) {
    $exe = if ($svc.PathName -match '^"([^"]+)"') { $Matches[1] } else { ($svc.PathName -split ' ')[0] }
    $dir = Split-Path -Parent $exe
    if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'core\xray.exe'))) { return $dir }
  }
  Join-Path $env:ProgramFiles 'FlyFrogLLC\Happ'
}

$HappDir    = Find-HappDir
# Happ's network cores run under SYSTEM: the HappService (happd) starts them. Allowing them by path for any
# user would let any program run xray.exe with its own config as a direct proxy, so they match only as SYSTEM.
$SystemAppRel = 'happd.exe', 'core\xray.exe', 'tun\sing-box.exe', 'tun2\tun2proxy-bin.exe'
# The Happ window runs as the user and starts the server pings itself. tcping only opens a TCP handshake,
# diag talks to happd over local IPC.
$UserAppRel   = 'Happ.exe', 'happ-tcping.exe', 'happ-diag.exe'
$TunAlias   = 'happ-xray'
$InstallDir = Join-Path $env:ProgramData 'HappKillSwitch'
$TestTargets = @(@('1.1.1.1', 443), @('8.8.8.8', 443), @('9.9.9.9', 443))
$WindhawkKey     = 'HKLM:\SOFTWARE\Windhawk\Engine\Settings'
$WindhawkExclude = 'xray.exe', 'sing-box.exe', 'tun2proxy-bin.exe', 'udpgw-server.exe', 'happd.exe', 'Happ.exe', 'happ-tcping.exe', 'happ-diag.exe', 'cowork-svc.exe'

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Command -ne 'status' -and -not (Test-Admin)) {
  $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" $Command"
  # Full path from the API, not from PATH or %SystemRoot%: the user controls both, and this process gets elevated.
  $ps51 = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
  Start-Process -FilePath $ps51 -Verb RunAs -ArgumentList $argList
  Write-Host 'Открываю окно администратора (подтверди UAC)...'
  return
}

function Say([string]$m)  { Write-Host $m }
function Good([string]$m) { Write-Host "[OK] $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "[!!] $m" -ForegroundColor Yellow }
# Any [XX] makes the script exit with code 1, so install.ps1 and uninstall.ps1 can tell a failed run.
$script:Failed = $false
function Bad([string]$m)  { $script:Failed = $true; Write-Host "[XX] $m" -ForegroundColor Red }

$cs = @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace HappKs
{
    [StructLayout(LayoutKind.Sequential)] public struct DisplayData { public IntPtr name; public IntPtr description; }
    [StructLayout(LayoutKind.Sequential)] public struct ByteBlob { public uint size; public IntPtr data; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Session
    {
        public Guid sessionKey; public DisplayData displayData; public uint flags; public uint txnWaitTimeoutInMSec;
        public uint processId; public IntPtr sid; public IntPtr username; public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Provider { public Guid providerKey; public DisplayData displayData; public uint flags; public ByteBlob providerData; public IntPtr serviceName; }

    [StructLayout(LayoutKind.Sequential)]
    public struct SubLayer { public Guid subLayerKey; public DisplayData displayData; public uint flags; public IntPtr providerKey; public ByteBlob providerData; public ushort weight; }

    // FWP_VALUE0 / FWP_CONDITION_VALUE0: type + 8-byte union (x64)
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct Value { [FieldOffset(0)] public uint type; [FieldOffset(8)] public ulong raw; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Condition { public Guid fieldKey; public uint matchType; public Value value; }

    [StructLayout(LayoutKind.Sequential)]
    public struct FwAction { public uint type; public Guid filterType; }

    [StructLayout(LayoutKind.Sequential)]
    public struct Filter
    {
        public Guid filterKey; public DisplayData displayData; public uint flags; public IntPtr providerKey; public ByteBlob providerData;
        public Guid layerKey; public Guid subLayerKey; public Value weight; public uint numFilterConditions; public IntPtr filterCondition;
        public FwAction action; public ulong context0; public ulong context1; public IntPtr reserved; public ulong filterId; public Value effectiveWeight;
    }

    public static class Native
    {
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, ref Session session, out IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref Provider provider, IntPtr sd);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref SubLayer subLayer, IntPtr sd);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr subLayer);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref Filter filter, IntPtr sd, out ulong id);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);
        [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr filter);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] public static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
        [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, out uint size);
        [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
    }

    public sealed class KillSwitch : IDisposable
    {
        public static readonly Guid ProviderKey = new Guid("5c2f3b0e-8f4e-4a57-9d1c-6a1b7e3d0001");
        public static readonly Guid SubLayerKey = new Guid("5c2f3b0e-8f4e-4a57-9d1c-6a1b7e3d0002");
        public const int MaxFilters = 64;
        public static Guid FilterKey(int i) { return new Guid("5c2f3b0e-8f4e-4a57-9d1c-6a1b7e3d" + (0xa000 + i).ToString("x4")); }

        static readonly Guid LayerConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        static readonly Guid LayerConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        static readonly Guid LayerRecvV4    = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        static readonly Guid LayerRecvV6    = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        static readonly Guid CondAppId      = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        static readonly Guid CondRemoteAddr = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        static readonly Guid CondRemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        static readonly Guid CondLocalPort  = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        static readonly Guid CondProtocol   = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        static readonly Guid CondFlags      = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        static readonly Guid CondIfType     = new Guid("daf8cd14-e09e-4c93-a5ae-c5c13b73ffca");
        static readonly Guid CondUserId     = new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");
        // Grants FWP_ACTRL_MATCH_FILTER (CC) to LocalSystem only: the filter matches only sockets opened under SYSTEM.
        public const string SystemOnlySddl = "D:(A;;CC;;;SY)";

        const uint RPC_C_AUTHN_WINNT = 10;
        const uint FWP_UINT8 = 1, FWP_UINT16 = 2, FWP_UINT32 = 3, FWP_BYTE_BLOB_TYPE = 12, FWP_SECURITY_DESCRIPTOR_TYPE = 14, FWP_V4_ADDR_MASK = 0x100, FWP_V6_ADDR_MASK = 0x101;
        const uint FWP_MATCH_EQUAL = 0, FWP_MATCH_FLAGS_ALL_SET = 6;
        const uint FWP_ACTION_BLOCK = 0x1001, FWP_ACTION_PERMIT = 0x1002;
        const uint FLAG_PERSISTENT = 1;
        const uint FWPM_FILTER_FLAG_DISABLED = 0x20;
        const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 1;
        const uint IF_TYPE_PROP_VIRTUAL = 53; // Wintun

        IntPtr engine = IntPtr.Zero;
        readonly List<IntPtr> allocs = new List<IntPtr>();
        readonly List<IntPtr> wfpAllocs = new List<IntPtr>();
        int nextIndex;
        readonly bool dryRun;
        readonly List<string> planned = new List<string>();
        string layerTag;
        IntPtr systemSd = IntPtr.Zero;   // FWP_BYTE_BLOB over a self-relative SD, built once per Install/Plan

        KillSwitch(bool dry) { dryRun = dry; LayoutCheck(); }

        public KillSwitch()
        {
            LayoutCheck();
            Session s = new Session();
            s.displayData.name = Str("Happ kill switch");
            s.txnWaitTimeoutInMSec = 15000;
            Check(Native.FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref s, out engine), "FwpmEngineOpen0");
        }

        public static void LayoutCheck()
        {
            if (IntPtr.Size != 8) throw new Exception("Need 64-bit PowerShell");
            Expect(Marshal.SizeOf(typeof(Filter)), 200, "sizeof FWPM_FILTER0");
            Expect(Marshal.OffsetOf(typeof(Filter), "weight").ToInt32(), 96, "FWPM_FILTER0.weight");
            Expect(Marshal.OffsetOf(typeof(Filter), "filterCondition").ToInt32(), 120, "FWPM_FILTER0.filterCondition");
            Expect(Marshal.OffsetOf(typeof(Filter), "action").ToInt32(), 128, "FWPM_FILTER0.action");
            Expect(Marshal.OffsetOf(typeof(Filter), "context0").ToInt32(), 152, "FWPM_FILTER0.providerContextKey");
            Expect(Marshal.OffsetOf(typeof(Filter), "filterId").ToInt32(), 176, "FWPM_FILTER0.filterId");
            Expect(Marshal.SizeOf(typeof(Condition)), 40, "sizeof FWPM_FILTER_CONDITION0");
            Expect(Marshal.OffsetOf(typeof(Condition), "value").ToInt32(), 24, "FWPM_FILTER_CONDITION0.conditionValue");
            Expect(Marshal.SizeOf(typeof(SubLayer)), 72, "sizeof FWPM_SUBLAYER0");
            Expect(Marshal.OffsetOf(typeof(SubLayer), "weight").ToInt32(), 64, "FWPM_SUBLAYER0.weight");
            Expect(Marshal.SizeOf(typeof(Provider)), 64, "sizeof FWPM_PROVIDER0");
            Expect(Marshal.SizeOf(typeof(Session)), 72, "sizeof FWPM_SESSION0");
        }

        static void Expect(int got, int want, string what)
        {
            if (got != want) throw new Exception("Struct layout mismatch: " + what + " = " + got + ", expected " + want);
        }

        // Self-relative security descriptor for an SDDL string (used as an ALE_USER_ID condition value).
        public static byte[] BuildSd(string sddl)
        {
            IntPtr sd; uint size;
            if (!Native.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out size))
                throw new Exception("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: " + Marshal.GetLastWin32Error());
            try { byte[] b = new byte[size]; Marshal.Copy(sd, b, 0, (int)size); return b; }
            finally { Native.LocalFree(sd); }
        }

        IntPtr SdBlob(string sddl)
        {
            byte[] b = BuildSd(sddl);
            IntPtr data = Alloc(b.Length);
            Marshal.Copy(b, 0, data, b.Length);
            IntPtr blob = Alloc(Marshal.SizeOf(typeof(ByteBlob)));
            ByteBlob bb = new ByteBlob(); bb.size = (uint)b.Length; bb.data = data;
            Marshal.StructureToPtr(bb, blob, false);
            return blob;
        }

        List<IntPtr> AppIds(string[] paths)
        {
            List<IntPtr> ids = new List<IntPtr>();
            foreach (string p in paths)
            {
                IntPtr id;
                Check(Native.FwpmGetAppIdFromFileName0(p, out id), "FwpmGetAppIdFromFileName0(" + p + ")");
                wfpAllocs.Add(id);
                ids.Add(id);
            }
            return ids;
        }

        // Dry run: the filters Install would add, as "layer|name|weight[|user=SYSTEM]", without touching WFP.
        public static string[] Plan(int userApps, int systemApps)
        {
            using (KillSwitch ks = new KillSwitch(true))
            {
                List<IntPtr> u = new List<IntPtr>(), s = new List<IntPtr>();
                for (int i = 0; i < userApps; i++) u.Add(IntPtr.Zero);
                for (int i = 0; i < systemApps; i++) s.Add(IntPtr.Zero);
                ks.AddAllLayers(u, s);
                return ks.planned.ToArray();
            }
        }

        void AddAllLayers(List<IntPtr> userIds, List<IntPtr> systemIds)
        {
            systemSd = SdBlob(SystemOnlySddl);
            nextIndex = 0;
            AddLayer(LayerConnectV4, false, "out", userIds, systemIds);
            AddLayer(LayerConnectV6, true, "out", userIds, systemIds);
            AddLayer(LayerRecvV4, false, "in", userIds, systemIds);
            AddLayer(LayerRecvV6, true, "in", userIds, systemIds);
        }

        public int Install(string[] userApps, string[] systemApps)
        {
            List<IntPtr> userIds = AppIds(userApps);
            List<IntPtr> systemIds = AppIds(systemApps);

            Check(Native.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            bool committed = false;
            try
            {
                RemoveObjects();

                // No WFP provider on purpose. Microsoft documents that a provider's filters are disabled at
                // every BFE start if the provider has no auto-start Windows service (FWPM_FILTER_FLAG_DISABLED).
                // Filters without a provider are not subject to that rule. RemoveObjects still deletes the
                // provider that older versions created.
                SubLayer sl = new SubLayer();
                sl.subLayerKey = SubLayerKey;
                sl.displayData.name = Str("Happ kill switch");
                sl.displayData.description = Str("Happ kill switch filters");
                sl.flags = FLAG_PERSISTENT;
                sl.weight = 0xFFFF;
                Check(Native.FwpmSubLayerAdd0(engine, ref sl, IntPtr.Zero), "FwpmSubLayerAdd0");

                AddAllLayers(userIds, systemIds);

                Check(Native.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
                committed = true;
                return nextIndex;
            }
            finally
            {
                if (!committed) Native.FwpmTransactionAbort0(engine);
            }
        }

        public void Uninstall()
        {
            Check(Native.FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            bool committed = false;
            try
            {
                RemoveObjects();
                Check(Native.FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
                committed = true;
            }
            finally
            {
                if (!committed) Native.FwpmTransactionAbort0(engine);
            }
        }

        // Filters that exist but that BFE reports as disabled (FWPM_FILTER_FLAG_DISABLED); set by CountFilters.
        public int DisabledFilters;
        // Filters that exist but that this account may not read (non-admin): their disabled flag is unknown.
        public int UnreadableFilters;

        public int CountFilters()
        {
            int n = 0;
            DisabledFilters = 0;
            UnreadableFilters = 0;
            for (int i = 0; i < MaxFilters; i++)
            {
                Guid k = FilterKey(i);
                IntPtr f;
                uint r = Native.FwpmFilterGetByKey0(engine, ref k, out f);
                if (r == 0)
                {
                    n++;
                    uint flags = (uint)Marshal.ReadInt32(f, (int)Marshal.OffsetOf(typeof(Filter), "flags"));
                    if ((flags & FWPM_FILTER_FLAG_DISABLED) != 0) DisabledFilters++;
                    Native.FwpmFreeMemory0(ref f);
                }
                else if (r == 5 || r == 0x80070005) { n++; UnreadableFilters++; }   // exists, but non-admin may not read it (missing keys return NOT_FOUND)
                else if (!IsNotFound(r)) Check(r, "FwpmFilterGetByKey0");
            }
            return n;
        }

        void AddLayer(Guid layer, bool v6, string dir, List<IntPtr> userIds, List<IntPtr> systemIds)
        {
            string tag = dir + (v6 ? " v6" : " v4");
            layerTag = tag;

            AddFilter(layer, "permit loopback " + tag, FWP_ACTION_PERMIT, 15,
                new Condition[] { CondInt(CondFlags, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_FLAGS_ALL_SET) });

            // Conditions on the same field are OR'ed, on different fields AND'ed:
            // (app1 OR app2 ...) for the user programs, (app1 OR ...) AND user is SYSTEM for the cores.
            if (userIds.Count > 0)
            {
                Condition[] apps = new Condition[userIds.Count];
                for (int i = 0; i < userIds.Count; i++) apps[i] = CondPtr(CondAppId, FWP_BYTE_BLOB_TYPE, userIds[i]);
                AddFilter(layer, "permit Happ programs (any user) " + tag, FWP_ACTION_PERMIT, 14, apps);
            }
            if (systemIds.Count > 0)
            {
                Condition[] svc = new Condition[systemIds.Count + 1];
                for (int i = 0; i < systemIds.Count; i++) svc[i] = CondPtr(CondAppId, FWP_BYTE_BLOB_TYPE, systemIds[i]);
                svc[systemIds.Count] = CondPtr(CondUserId, FWP_SECURITY_DESCRIPTOR_TYPE, systemSd);
                AddFilter(layer, "permit Happ services (SYSTEM only) " + tag, FWP_ACTION_PERMIT, 14, svc);
            }

            AddFilter(layer, "permit tunnel (Wintun) " + tag, FWP_ACTION_PERMIT, 13,
                new Condition[] { CondInt(CondIfType, FWP_UINT32, IF_TYPE_PROP_VIRTUAL, FWP_MATCH_EQUAL) });

            // DHCP: outgoing requests go to 255.255.255.255 or to a private DHCP server, both covered by the LAN
            // rule below; an outgoing DHCP rule to any address would give every program a UDP channel to any host
            // via local port 68. Only the reply from a DHCP server with a public address (some ISPs) needs its own
            // inbound rule. Renewal with such a server falls back to broadcast (rebind), as with WireGuard.
            // DHCPv6 needs none: it runs between fe80::/10 and ff02::1:2, inside the LAN rule.
            if (dir == "in" && !v6)
                AddFilter(layer, "permit DHCP " + tag, FWP_ACTION_PERMIT, 12, new Condition[] {
                    CondInt(CondProtocol, FWP_UINT8, 17, FWP_MATCH_EQUAL),
                    CondInt(CondLocalPort, FWP_UINT16, 68, FWP_MATCH_EQUAL),
                    CondInt(CondRemotePort, FWP_UINT16, 67, FWP_MATCH_EQUAL) });

            Condition[] lan = v6
                ? new Condition[] { V6("fe80::", 10), V6("ff00::", 8), V6("fc00::", 7) }
                : new Condition[] { V4(10, 0, 0, 0, 8), V4(172, 16, 0, 0, 12), V4(192, 168, 0, 0, 16),
                                    V4(169, 254, 0, 0, 16), V4(224, 0, 0, 0, 4), V4(255, 255, 255, 255, 32) };
            AddFilter(layer, "permit LAN " + tag, FWP_ACTION_PERMIT, 11, lan);

            AddFilter(layer, "block everything else " + tag, FWP_ACTION_BLOCK, 0, new Condition[0]);
        }

        void AddFilter(Guid layer, string name, uint action, byte weight, Condition[] conds)
        {
            if (nextIndex >= MaxFilters) throw new Exception("Too many filters");
            bool byUser = false;
            foreach (Condition c in conds) if (c.fieldKey == CondUserId) byUser = true;
            planned.Add(layerTag + "|" + name + "|w" + weight + (byUser ? "|user=SYSTEM" : ""));
            if (dryRun) { nextIndex++; return; }
            Filter f = new Filter();
            f.filterKey = FilterKey(nextIndex);
            f.displayData.name = Str("Happ kill switch: " + name);
            f.displayData.description = Str("Happ kill switch");
            f.flags = FLAG_PERSISTENT;
            f.layerKey = layer;
            f.subLayerKey = SubLayerKey;
            f.weight.type = FWP_UINT8;
            f.weight.raw = weight;
            f.numFilterConditions = (uint)conds.Length;
            if (conds.Length > 0)
            {
                int sz = Marshal.SizeOf(typeof(Condition));
                IntPtr arr = Alloc(sz * conds.Length);
                for (int i = 0; i < conds.Length; i++) Marshal.StructureToPtr(conds[i], IntPtr.Add(arr, i * sz), false);
                f.filterCondition = arr;
            }
            f.action.type = action;
            ulong id;
            Check(Native.FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id), "FwpmFilterAdd0 [" + name + "]");
            nextIndex++;
        }

        void RemoveObjects()
        {
            for (int i = 0; i < MaxFilters; i++)
            {
                Guid k = FilterKey(i);
                IgnoreNotFound(Native.FwpmFilterDeleteByKey0(engine, ref k), "FwpmFilterDeleteByKey0");
            }
            Guid s = SubLayerKey;
            IgnoreNotFound(Native.FwpmSubLayerDeleteByKey0(engine, ref s), "FwpmSubLayerDeleteByKey0");
            Guid p = ProviderKey;
            IgnoreNotFound(Native.FwpmProviderDeleteByKey0(engine, ref p), "FwpmProviderDeleteByKey0");
        }

        Condition V4(byte a, byte b, byte c, byte d, int prefix)
        {
            uint addr = ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;   // host byte order
            uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            IntPtr p = Alloc(8);
            Marshal.WriteInt32(p, 0, unchecked((int)addr));
            Marshal.WriteInt32(p, 4, unchecked((int)mask));
            return CondPtr(CondRemoteAddr, FWP_V4_ADDR_MASK, p);
        }

        Condition V6(string addr, byte prefix)
        {
            byte[] b = IPAddress.Parse(addr).GetAddressBytes();
            IntPtr p = Alloc(24);
            Marshal.Copy(b, 0, p, 16);
            Marshal.WriteByte(p, 16, prefix);
            return CondPtr(CondRemoteAddr, FWP_V6_ADDR_MASK, p);
        }

        static Condition CondPtr(Guid field, uint type, IntPtr p)
        {
            Condition c = new Condition();
            c.fieldKey = field; c.matchType = FWP_MATCH_EQUAL; c.value.type = type; c.value.raw = unchecked((ulong)p.ToInt64());
            return c;
        }

        static Condition CondInt(Guid field, uint type, uint v, uint match)
        {
            Condition c = new Condition();
            c.fieldKey = field; c.matchType = match; c.value.type = type; c.value.raw = v;
            return c;
        }

        IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(size);
            Marshal.Copy(new byte[size], 0, p, size);
            allocs.Add(p);
            return p;
        }

        IntPtr Str(string s)
        {
            IntPtr p = Marshal.StringToHGlobalUni(s);
            allocs.Add(p);
            return p;
        }

        static bool IsNotFound(uint r)
        {
            return r == 0x80320003 || r == 0x80320005 || r == 0x80320007 || r == 0x80320008;
        }

        static void IgnoreNotFound(uint r, string what)
        {
            if (r == 0 || IsNotFound(r)) return;
            Check(r, what);
        }

        static void Check(uint r, string what)
        {
            if (r == 0) return;
            string hint = "";
            if (r == 5 || r == 0x80070005) hint = " (access denied: run as Administrator)";
            else if (r == 0x80320002) hint = " (condition not found)";
            else if (r == 0x80320009) hint = " (already exists)";
            throw new Exception(what + " failed: 0x" + r.ToString("X8") + hint);
        }

        public void Dispose()
        {
            if (engine != IntPtr.Zero) { Native.FwpmEngineClose0(engine); engine = IntPtr.Zero; }
            for (int i = 0; i < wfpAllocs.Count; i++) { IntPtr p = wfpAllocs[i]; Native.FwpmFreeMemory0(ref p); }
            wfpAllocs.Clear();
            foreach (IntPtr p in allocs) Marshal.FreeHGlobal(p);
            allocs.Clear();
        }
    }
}
'@

if (-not ('HappKs.KillSwitch' -as [type])) { Add-Type -TypeDefinition $cs -Language CSharp }

function Get-HappApps {
  $existing = { param($rel) @(foreach ($r in $rel) { $p = Join-Path $HappDir $r; if (Test-Path -LiteralPath $p) { $p } }) }
  $sys = & $existing $SystemAppRel
  if (-not ($sys | Where-Object { $_ -like '*\core\xray.exe' })) {
    throw "Не найден $HappDir\core\xray.exe. Happ установлен в другое место?"
  }
  [pscustomobject]@{ User = [string[]](& $existing $UserAppRel); System = [string[]]$sys }
}

function Test-TunnelUp {
  $a = Get-NetAdapter -Name $TunAlias -ErrorAction SilentlyContinue
  [bool]($a -and $a.Status -eq 'Up')
}

# Connectivity checks are in-process TCP connects, not curl: Microsoft Defender flags
# "curl -s -o NUL ..." launched from an elevated PowerShell as ClickFix (Trojan) and kills it,
# which would make the self-test report a false failure.
function Test-Tcp([string]$Ip, [int]$Port, [string]$BindIp) {
  $c = $null
  try {
    if ($BindIp) {
      $c = [System.Net.Sockets.TcpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($BindIp), 0))
    } else {
      $c = [System.Net.Sockets.TcpClient]::new([System.Net.Sockets.AddressFamily]::InterNetwork)
    }
    $task = $c.ConnectAsync($Ip, $Port)
    [bool]($task.Wait(6000) -and $c.Connected)
  } catch {
    $false
  } finally {
    if ($c) { $c.Close() }
  }
}

function Test-Internet([string]$BindIp) {
  foreach ($t in $TestTargets) { if (Test-Tcp $t[0] $t[1] $BindIp) { return $true } }
  $false
}

function Get-PhysicalIPv4 {
  $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne $TunAlias -and $_.NextHop -ne '0.0.0.0' } |
    Sort-Object RouteMetric | Select-Object -First 1
  if (-not $r) { return $null }
  (Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
}

function Get-FilterCount {
  (Get-FilterState).Count
}

# Count = filters present; Disabled = filters BFE reports as disabled (readable only with admin rights);
# Unreadable = filters present but not readable by this account, so their disabled flag is unknown.
function Get-FilterState {
  $ks = New-Object HappKs.KillSwitch
  try {
    $n = $ks.CountFilters()
    [pscustomobject]@{ Count = $n; Disabled = $ks.DisabledFilters; Unreadable = $ks.UnreadableFilters }
  } finally { $ks.Dispose() }
}

# How many filters "on" would install with the Happ found now; $null if Happ is not found.
function Get-ExpectedFilterCount {
  try { $a = Get-HappApps } catch { return $null }
  @([HappKs.KillSwitch]::Plan(@($a.User).Count, @($a.System).Count)).Count
}

function Protect-InstallDir {
  if (-not $PSScriptRoot -or ($PSScriptRoot.TrimEnd('\') -ine $InstallDir.TrimEnd('\'))) { return }
  # Folder: owner Administrators, explicit ACL (Admins/SYSTEM full, Users read+execute), inherited by children.
  & icacls.exe $InstallDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
  & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q | Out-Null
  & icacls.exe (Join-Path $InstallDir '*') /reset /T /C /Q | Out-Null
}

function Set-WindhawkExclusions {
  if (-not (Test-Path $WindhawkKey)) { return }
  $cur = [string](Get-ItemProperty -Path $WindhawkKey -Name Exclude -ErrorAction SilentlyContinue).Exclude
  $items = New-Object System.Collections.Generic.List[string]
  foreach ($p in (@($cur -split '\|') + $WindhawkExclude)) {
    if ($p -and -not ($items | Where-Object { $_ -ieq $p })) { $items.Add($p) }
  }
  $new = $items -join '|'
  if ($new -ne $cur) {
    Set-ItemProperty -Path $WindhawkKey -Name Exclude -Value $new -Type String
    Good 'Windhawk: процессы Happ и Claude VM добавлены в исключения.'
    Warn 'Windhawk применит их только после своего перезапуска (Restart-Service Windhawk от администратора), потом переподключи Happ.'
  }
}

function Invoke-On {
  $apps = Get-HappApps
  $ks = New-Object HappKs.KillSwitch
  try { $n = $ks.Install($apps.User, $apps.System) } finally { $ks.Dispose() }
  Good "Kill switch ВКЛЮЧЁН: $n постоянных фильтров WFP (переживают падение xray, выход Happ и перезагрузку)."
  $leaf = { param($l) ($l | ForEach-Object { Split-Path $_ -Leaf }) -join ', ' }
  Say ('Напрямую разрешены: ' + (& $leaf $apps.System) + ' (только под SYSTEM, как их запускает служба Happ); ' +
    (& $leaf $apps.User) + '; loopback, локальная сеть, ответы DHCP. Остальное только через туннель.')
  Protect-InstallDir
  Set-WindhawkExclusions

  if (Test-TunnelUp) {
    if (Test-Internet) {
      Good 'Через туннель интернет работает.'
    } else {
      # Never roll back on our own: once on, the kill switch stays on until an explicit "off".
      Bad 'Через туннель интернет сейчас НЕ работает. Kill switch остаётся ВКЛЮЧЁННЫМ: без VPN трафик не пойдёт.'
      Warn 'Переподключи Happ или смени сервер. Выключить защиту можно только вручную: killswitch off.'
      return
    }
    $ip = Get-PhysicalIPv4
    if ($ip) {
      if (Test-Internet $ip) { Bad "Прямой выход через $ip НЕ заблокирован, kill switch не действует!" }
      else { Good "Прямой выход мимо туннеля (через $ip) заблокирован." }
    }
  } else {
    Warn 'Happ сейчас не подключён: интернета не будет, пока он не подключится. Если не подключается, выполни off.'
  }
}

function Invoke-Off {
  $ks = New-Object HappKs.KillSwitch
  try { $ks.Uninstall() } finally { $ks.Dispose() }
  Good 'Kill switch ВЫКЛЮЧЕН: фильтры удалены, интернет работает и без VPN.'
}

function Invoke-Simulate {
  if ((Get-FilterCount) -eq 0) { throw 'Kill switch выключен. Сначала выполни on.' }
  $x = Get-Process -Name xray -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $x) { throw 'xray.exe не запущен. Подключи Happ и повтори.' }
  Warn 'Сейчас убью xray.exe, как при том падении. Интернет пропадёт, пока ты не переподключишь Happ.'
  $ans = Read-Host 'Напиши YES, чтобы продолжить'
  if ($ans -cne 'YES') { Say 'Отменено.'; return }

  Stop-Process -Id $x.Id -Force
  Say 'xray убит. Жду 6 секунд, пока Happ снимет туннель...'
  Start-Sleep -Seconds 6
  if (Test-TunnelUp) { Warn 'Туннель ещё поднят, проверка может быть неточной.' }
  if (Test-Internet) { Bad 'УТЕЧКА: интернет доступен без туннеля!' }
  else { Good 'Без туннеля интернет закрыт: kill switch сработал.' }

  $wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
  if (Test-Path $wsl) {
    # Plain "curl --head", judged by exit code only. 7/28 = no route / timeout: nothing got through.
    # 0, and 35/52/56/60 (TLS or reply errors), all mean the TCP handshake with 1.1.1.1 succeeded: a leak.
    $job = Start-Job { & wsl.exe --exec curl --head --max-time 6 https://1.1.1.1/ 2>&1 | Out-Null; $LASTEXITCODE }
    if (Wait-Job $job -Timeout 40) {
      $c = "$(Receive-Job $job -ErrorAction SilentlyContinue | Select-Object -Last 1)".Trim()
      if ($c -in '0', '35', '52', '56', '60') { Bad "WSL/Docker: трафик ИДЁТ мимо kill switch (NAT виртуалки не закрыт, код curl $c)." }
      elseif ($c -in '7', '28') { Good 'WSL/Docker: тоже закрыт.' }
      else { Say "WSL: непонятный результат (код $c), пропускаю." }
    } else { Say 'WSL не ответил за 40 с, пропускаю.' }
    Remove-Job $job -Force
  }

  Say 'Теперь подключись в Happ. Жду до 3 минут...'
  $deadline = (Get-Date).AddMinutes(3)
  while ((Get-Date) -lt $deadline) {
    if ((Test-TunnelUp) -and (Test-Internet)) { Good 'Happ снова подключён, интернет через туннель работает.'; return }
    Start-Sleep -Seconds 3
  }
  Warn 'За 3 минуты Happ не подключился. Подключи вручную; если не выходит, выполни off.'
}

function Show-Status {
  Say ''
  Say '=== Состояние ==='
  try {
    $st = Get-FilterState
    $n = $st.Count
    $want = Get-ExpectedFilterCount
    if ($n -eq 0) { Warn 'Kill switch ВЫКЛЮЧЕН.' }
    elseif ($st.Disabled -gt 0) { Bad "Windows ОТКЛЮЧИЛА $($st.Disabled) из $n фильтров: защита не действует. Выполни killswitch on." }
    elseif ($null -ne $want -and $n -ne $want) {
      Bad "Фильтров $n, а эта версия ставит ${want}: они от другой версии скрипта или неполные. Выполни killswitch on."
    }
    elseif ($st.Unreadable -gt 0) {
      Warn "Фильтры на месте ($n), но отключила ли их Windows, видно только администратору: killswitch on или status из окна администратора."
    }
    else { Good "Kill switch ВКЛЮЧЁН: $n фильтров WFP, все действуют." }
  } catch { Warn "Не удалось прочитать фильтры WFP: $($_.Exception.Message)" }

  if (Test-TunnelUp) { Good "Туннель $TunAlias поднят." } else { Warn "Туннель $TunAlias не поднят (Happ не подключён)." }

  $x = Get-Process -Name xray -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($x) {
    Say "xray.exe работает, PID $($x.Id)."
    if (Test-Admin) {
      try {
        $wh = @($x.Modules | Where-Object { $_.FileName -like '*\Windhawk\*' } | ForEach-Object { $_.ModuleName })
        if ($wh.Count) { Warn "В xray.exe ещё загружен Windhawk ($($wh.Count) модулей). Переподключи Happ, чтобы xray запустился чистым." }
        else { Good 'В xray.exe нет модулей Windhawk.' }
      } catch { Say "Модули xray прочитать не удалось: $($_.Exception.Message)" }
    }
  } else { Say 'xray.exe не запущен.' }

  if (Test-Path $WindhawkKey) {
    $ex = [string](Get-ItemProperty -Path $WindhawkKey -Name Exclude -ErrorAction SilentlyContinue).Exclude
    if ($ex -match '(^|\|)xray\.exe(\||$)') { Good 'Windhawk: xray.exe в исключениях.' } else { Warn 'Windhawk: xray.exe НЕ в исключениях.' }
  }
  Say ''
  Say "Команды: on | off | status | simulate   (скрипт: $PSCommandPath)"
}

try {
  switch ($Command) {
    'on'       { Invoke-On; Show-Status }
    'off'      { Invoke-Off; Show-Status }
    'status'   { Show-Status }
    'simulate' { Invoke-Simulate; Show-Status }
  }
} catch {
  Bad $_.Exception.Message
}
# Always exit explicitly: otherwise $LASTEXITCODE keeps the code of the last native command (icacls).
if ($script:Failed) { exit 1 } else { exit 0 }
