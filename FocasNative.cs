using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace AiotFocasStarter;

/// <summary>
/// Clean-room, original P/Invoke declarations for read-only FANUC FOCAS2 Ethernet diagnostics.
///
/// IMPORTANT LICENSE &amp; IP BOUNDARY:
/// This repository contains ZERO proprietary FANUC DLLs or C/C++ header files.
/// To execute live FOCAS calls, copy your own licensed FANUC FOCAS2 runtime DLLs into the
/// executable directory (or pass <c>--dll-dir &lt;path&gt;</c>):
///   - 64-bit process (x64, default): <c>FWLIB64.dll</c> + <c>fwlibe64.dll</c> (+ series DLLs such as <c>fwlib30i64.dll</c> / <c>fwlib0iD64.dll</c>)
///   - 32-bit process (x86):          <c>FWLIB32.dll</c> + <c>fwlibe1.dll</c>  (+ series DLLs such as <c>fwlib30i.dll</c> / <c>fwlib0iD.dll</c>)
/// </summary>
public static class FocasNative
{
    private const string LogicalLibraryName = "fwlib_focas";
    private static string? _customDllDirectory;
    private static int _resolverRegistered;

    // Standard FOCAS return codes (EW_*).
    public const short EW_SOCKET = -16;   // Windows socket / TCP 8193 communication error
    public const short EW_NODLL = -15;    // Companion transport/series DLL missing (e.g. fwlibe64.dll / fwlibe1.dll)
    public const short EW_BUS = -11;      // Bus error
    public const short EW_SYSTEM2 = -10;  // System2 error
    public const short EW_HSSB = -9;      // HSSB communication error
    public const short EW_HANDLE = -8;    // Invalid or unallocated library handle (often abbreviated EW_HNDL)
    public const short EW_HNDL = EW_HANDLE;
    public const short EW_VERSION = -7;   // CNC/library version mismatch
    public const short EW_UNEXP = -6;     // Unexpected library state
    public const short EW_SYSTEM = -5;    // CNC system error
    public const short EW_PARITY = -4;    // Shared RAM parity error
    public const short EW_MMCSYS = -3;    // EMM386 or MMCSYS driver error
    public const short EW_RESET = -2;     // Reset or stop request occurred
    public const short EW_BUSY = -1;      // CNC subsystem busy; retry after short backoff
    public const short EW_OK = 0;         // Success
    public const short EW_FUNC = 1;       // Function not executed / not available
    public const short EW_LENGTH = 2;     // Data block length error
    public const short EW_NUMBER = 3;     // Data number / address range error
    public const short EW_ATTRIB = 4;     // Data attribute / type error
    public const short EW_DATA = 5;       // Data value error
    public const short EW_NOOPT = 6;      // Required FOCAS / CNC option not enabled on controller
    public const short EW_PROT = 7;       // Write protection enabled (not triggered by read-only calls)
    public const short EW_OVRFLOW = 8;    // CNC buffer overflow
    public const short EW_PARAM = 9;      // CNC parameter setting incorrect
    public const short EW_BUFFER = 10;    // Host/driver buffer full
    public const short EW_PATH = 11;      // Path number error
    public const short EW_MODE = 12;      // Invalid CNC mode for requested operation
    public const short EW_REJECT = 13;    // Execution rejected by CNC
    public const short EW_DTSRVR = 14;    // Data server error
    public const short EW_ALARM = 15;     // Operation blocked by active CNC alarm
    public const short EW_STOP = 16;      // CNC stopped / emergency state
    public const short EW_PASSWD = 17;    // Data protection password required

    public static string ExpectedPrimaryDllName =>
        Environment.Is64BitProcess ? "FWLIB64.dll" : "FWLIB32.dll";

    public static string ExpectedTransportDllName =>
        Environment.Is64BitProcess ? "fwlibe64.dll" : "fwlibe1.dll";

    public static string WrongBitnessDllName =>
        Environment.Is64BitProcess ? "FWLIB32.dll" : "FWLIB64.dll";

    /// <summary>
    /// Registers the runtime P/Invoke DLL resolver so the same managed binary selects
    /// <c>FWLIB64.dll</c> under x64 processes and <c>FWLIB32.dll</c> under x86 processes.
    /// </summary>
    public static void ConfigureResolver(string? customDllDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(customDllDirectory))
        {
            _customDllDirectory = Path.GetFullPath(customDllDirectory);
        }

        if (Interlocked.Exchange(ref _resolverRegistered, 1) == 0)
        {
            NativeLibrary.SetDllImportResolver(typeof(FocasNative).Assembly, ResolveLibrary);
        }
    }

    private static IntPtr ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (!string.Equals(libraryName, LogicalLibraryName, StringComparison.Ordinal))
        {
            return IntPtr.Zero;
        }

        string targetDll = ExpectedPrimaryDllName;
        foreach (string dir in GetCandidateDirectories())
        {
            string fullPath = Path.Combine(dir, targetDll);
            if (File.Exists(fullPath))
            {
                return NativeLibrary.Load(fullPath);
            }
        }

        return NativeLibrary.Load(targetDll, assembly, searchPath);
    }

    public static IReadOnlyList<string> GetCandidateDirectories()
    {
        var dirs = new List<string>();
        if (!string.IsNullOrWhiteSpace(_customDllDirectory) && Directory.Exists(_customDllDirectory))
        {
            dirs.Add(_customDllDirectory);
        }

        string baseDir = AppContext.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(baseDir) && !dirs.Contains(baseDir, StringComparer.OrdinalIgnoreCase))
        {
            dirs.Add(baseDir);
        }

        string cwd = Environment.CurrentDirectory;
        if (!string.IsNullOrWhiteSpace(cwd) && !dirs.Contains(cwd, StringComparer.OrdinalIgnoreCase))
        {
            dirs.Add(cwd);
        }

        return dirs;
    }

    /// <summary>
    /// Inspects local search directories for user-supplied FANUC FOCAS2 DLLs, checks PE COFF
    /// machine architecture (x64 0x8664 vs x86 0x014C), and verifies companion Ethernet transport DLL presence.
    /// </summary>
    public static DllReadinessReport InspectDllReadiness(string? customDllDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(customDllDirectory))
        {
            _customDllDirectory = Path.GetFullPath(customDllDirectory);
        }

        string processArch = Environment.Is64BitProcess ? "x64 (64-bit)" : "x86 (32-bit)";
        ushort expectedPeMachine = Environment.Is64BitProcess ? (ushort)0x8664 : (ushort)0x014C;

        string? primaryPath = null;
        string? transportPath = null;
        string? wrongBitnessPath = null;

        foreach (string dir in GetCandidateDirectories())
        {
            primaryPath ??= FindFileCaseInsensitive(dir, ExpectedPrimaryDllName);
            transportPath ??= FindFileCaseInsensitive(dir, ExpectedTransportDllName);
            wrongBitnessPath ??= FindFileCaseInsensitive(dir, WrongBitnessDllName);
        }

        if (primaryPath is null)
        {
            string hint = wrongBitnessPath is not null
                ? $"Found {Path.GetFileName(wrongBitnessPath)} at '{wrongBitnessPath}', but current .NET process is {processArch}. " +
                  $"Either copy {ExpectedPrimaryDllName} + {ExpectedTransportDllName}, or run dotnet in matching bitness."
                : $"Copy your licensed {ExpectedPrimaryDllName} and {ExpectedTransportDllName} into '{AppContext.BaseDirectory}' (or pass --dll-dir <path>).";

            return new DllReadinessReport(
                IsReady: false,
                ProcessArchitecture: processArch,
                ExpectedPrimaryDll: ExpectedPrimaryDllName,
                ExpectedTransportDll: ExpectedTransportDllName,
                FoundPrimaryDllPath: null,
                FoundTransportDllPath: transportPath,
                PeArchitectureLabel: "missing",
                DiagnosticMessage: hint);
        }

        ushort? machine = TryReadPeMachine(primaryPath);
        string peLabel = machine switch
        {
            0x8664 => "x64 (0x8664)",
            0x014C => "x86 (0x014C)",
            0xAA64 => "ARM64 (0xAA64)",
            null => "unreadable-pe",
            _ => $"0x{machine.Value:X4}"
        };

        if (machine.HasValue && machine.Value != expectedPeMachine)
        {
            return new DllReadinessReport(
                IsReady: false,
                ProcessArchitecture: processArch,
                ExpectedPrimaryDll: ExpectedPrimaryDllName,
                ExpectedTransportDll: ExpectedTransportDllName,
                FoundPrimaryDllPath: primaryPath,
                FoundTransportDllPath: transportPath,
                PeArchitectureLabel: peLabel,
                DiagnosticMessage:
                    $"Bitness mismatch: '{primaryPath}' has PE header {peLabel}, while current process is {processArch}. " +
                    "This triggers BadImageFormatException at P/Invoke time.");
        }

        if (transportPath is null)
        {
            return new DllReadinessReport(
                IsReady: false,
                ProcessArchitecture: processArch,
                ExpectedPrimaryDll: ExpectedPrimaryDllName,
                ExpectedTransportDll: ExpectedTransportDllName,
                FoundPrimaryDllPath: primaryPath,
                FoundTransportDllPath: null,
                PeArchitectureLabel: peLabel,
                DiagnosticMessage:
                    $"Found '{primaryPath}', but companion Ethernet library '{ExpectedTransportDllName}' is missing from the same folder. " +
                    "Without it, cnc_allclibhndl3 fails with EW_NODLL (-15).");
        }

        return new DllReadinessReport(
            IsReady: true,
            ProcessArchitecture: processArch,
            ExpectedPrimaryDll: ExpectedPrimaryDllName,
            ExpectedTransportDll: ExpectedTransportDllName,
            FoundPrimaryDllPath: primaryPath,
            FoundTransportDllPath: transportPath,
            PeArchitectureLabel: peLabel,
            DiagnosticMessage: $"OK: {ExpectedPrimaryDllName} ({peLabel}) and {ExpectedTransportDllName} verified.");
    }

    private static string? FindFileCaseInsensitive(string directory, string fileName)
    {
        if (!Directory.Exists(directory))
        {
            return null;
        }

        string direct = Path.Combine(directory, fileName);
        if (File.Exists(direct))
        {
            return direct;
        }

        foreach (string entry in Directory.EnumerateFiles(directory))
        {
            if (string.Equals(Path.GetFileName(entry), fileName, StringComparison.OrdinalIgnoreCase))
            {
                return entry;
            }
        }

        return null;
    }

    private static ushort? TryReadPeMachine(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var br = new BinaryReader(fs);
            if (fs.Length < 64 || br.ReadUInt16() != 0x5A4D) // "MZ"
            {
                return null;
            }

            fs.Seek(0x3C, SeekOrigin.Begin);
            int peOffset = br.ReadInt32();
            if (peOffset <= 0 || peOffset + 6 > fs.Length)
            {
                return null;
            }

            fs.Seek(peOffset, SeekOrigin.Begin);
            if (br.ReadUInt32() != 0x00004550) // "PE\0\0"
            {
                return null;
            }

            return br.ReadUInt16();
        }
        catch
        {
            return null;
        }
    }

    // -------------------------------------------------------------------------
    // Clean-Room P/Invoke Entry Points (Read-Only Telemetry Subset)
    // Note: C 'long' on Windows (both Win32 and Win64 LLP64) is 32-bit Int32 ('int').
    // -------------------------------------------------------------------------

    /// <summary>
    /// Allocates a FOCAS library handle over TCP/IP Ethernet (default CNC port 8193).
    /// Always pair every <c>EW_OK</c> allocation with <see cref="cnc_freelibhndl"/> in a <c>finally</c> block.
    /// </summary>
    [DllImport(LogicalLibraryName, EntryPoint = "cnc_allclibhndl3", CallingConvention = CallingConvention.Winapi, CharSet = CharSet.Ansi)]
    public static extern short cnc_allclibhndl3(
        [MarshalAs(UnmanagedType.LPStr)] string ipAddr,
        ushort port,
        int timeoutSeconds,
        out ushort flibHndl);

    /// <summary>
    /// Releases a FOCAS library handle allocated by <see cref="cnc_allclibhndl3"/>.
    /// Failing to release handles on disconnect leaks TCP sessions on the CNC Ethernet board.
    /// </summary>
    [DllImport(LogicalLibraryName, EntryPoint = "cnc_freelibhndl", CallingConvention = CallingConvention.Winapi)]
    public static extern short cnc_freelibhndl(ushort flibHndl);

    /// <summary>
    /// Reads controller mode, cycle run status, motion/MSTB flags, E-stop, and alarm state (<c>ODBST</c>).
    /// </summary>
    [DllImport(LogicalLibraryName, EntryPoint = "cnc_statinfo", CallingConvention = CallingConvention.Winapi)]
    public static extern short cnc_statinfo(ushort flibHndl, out OdbSt statInfo);

    /// <summary>
    /// Reads actual rotational speed (RPM) of the active serial spindle (<c>ODBACT</c>).
    /// </summary>
    [DllImport(LogicalLibraryName, EntryPoint = "cnc_acts", CallingConvention = CallingConvention.Winapi)]
    public static extern short cnc_acts(ushort flibHndl, out OdbAct actualSpindle);

    /// <summary>
    /// Reads currently active CNC alarm messages (<c>ODBALMMSG2</c>, FOCAS2).
    /// Pass <c>type = -1</c> to retrieve all alarm categories at once.
    /// </summary>
    [DllImport(LogicalLibraryName, EntryPoint = "cnc_rdalmmsg2", CallingConvention = CallingConvention.Winapi)]
    public static extern short cnc_rdalmmsg2(
        ushort flibHndl,
        short type,
        ref short num,
        [In, Out] OdbAlmMsg2[] alarmMessages);

    // -------------------------------------------------------------------------
    // Struct Layouts (Pack = 4 matches Windows FOCAS 32-bit & 64-bit C ABI)
    // -------------------------------------------------------------------------

    /// <summary>
    /// CNC status structure (<c>ODBST</c>) for FANUC Series 0i-A/B/C/D/F, 16i/18i/21i, 30i/31i/32i/35i, and PMi.
    /// Includes 5 trailing guard words so older Series 15-style 14-word responses cannot overrun managed memory.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct OdbSt
    {
        public short Hdck;       // Manual handle re-trace status
        public short TmMode;     // T/M mode selection (compound lathes/mills)
        public short Aut;        // Automatic/manual mode selection (MDI, MEM, EDIT, HANDLE, JOG, etc.)
        public short Run;        // Automatic operation status (RESET, STOP, HOLD, START, MSTR)
        public short Motion;     // Axis movement / dwell status
        public short Mstb;       // M, S, T, B auxiliary function FIN wait status
        public short Emergency;  // Emergency stop status (0 = normal, 1 = EMG, 2 = RESET)
        public short Alarm;      // Alarm summary flag (0 = normal, non-zero = active alarm/warning)
        public short Edit;       // Program editing / background edit status

        // Safety tail padding for legacy 14-short controller variants.
        private readonly short _reserved0;
        private readonly short _reserved1;
        private readonly short _reserved2;
        private readonly short _reserved3;
        private readonly short _reserved4;
    }

    /// <summary>
    /// Actual spindle speed structure (<c>ODBACT</c>) returned by <see cref="cnc_acts"/>.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct OdbAct
    {
        public short Dummy0;
        public short Dummy1;
        public int Data;         // Actual spindle speed in RPM (C 'long' = 32-bit int on Windows)
    }

    /// <summary>
    /// Active alarm message entry (<c>ODBALMMSG2</c>, 76 bytes) returned by <see cref="cnc_rdalmmsg2"/>.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct OdbAlmMsg2
    {
        public int AlmNo;        // Alarm number (C 'long' = 32-bit int on Windows)
        public short Type;       // Alarm category code
        public short Axis;       // 1-based axis number (0 if non-axis alarm)
        public short Dummy;      // Alignment / reserved
        public short MsgLen;     // Exact byte length of valid text in AlmMsg (0..64)

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)]
        public byte[] AlmMsg;    // Raw alarm text buffer; slice strictly by MsgLen!

        public readonly string GetMessageText()
        {
            if (AlmMsg is null || MsgLen <= 0)
            {
                return string.Empty;
            }

            int safeLen = Math.Clamp((int)MsgLen, 0, Math.Min(64, AlmMsg.Length));
            int nulIndex = Array.IndexOf(AlmMsg, (byte)0, 0, safeLen);
            if (nulIndex >= 0)
            {
                safeLen = nulIndex;
            }

            return Encoding.ASCII.GetString(AlmMsg, 0, safeLen).Trim();
        }
    }

    public static string FormatMode(short aut) => aut switch
    {
        0 => "MDI",
        1 => "MEM (Memory / Auto)",
        2 => "**** (None)",
        3 => "EDIT",
        4 => "HANDLE (MPG)",
        5 => "JOG",
        6 => "Teach in JOG",
        7 => "Teach in HANDLE",
        8 => "INC (Incremental Feed)",
        9 => "REF (Reference Return)",
        10 => "REMOTE / DNC",
        _ => $"MODE_{aut}"
    };

    public static string FormatRunStatus(short run) => run switch
    {
        0 => "RESET (****)",
        1 => "STOP",
        2 => "HOLD (Feed Hold)",
        3 => "START (Cycle Running)",
        4 => "MSTR (Manual / Jog Retract)",
        _ => $"RUN_{run}"
    };

    public static string FormatEmergency(short emg) => emg switch
    {
        0 => "NORMAL",
        1 => "EMERGENCY_STOP (EMG)",
        2 => "RESET",
        3 => "WAIT",
        _ => $"EMG_{emg}"
    };

    public static string DescribeError(short code) => code switch
    {
        EW_OK => "EW_OK (0): Success.",
        EW_SOCKET =>
            "EW_SOCKET (-16): TCP/IP socket error. Check (1) CNC Embedded/Fast Ethernet IP & port 8193 enabled, " +
            "(2) firewall/VLAN routing, (3) CNC concurrent FOCAS connection cap not exhausted by leaked handles.",
        EW_NODLL =>
            $"EW_NODLL (-15): Missing companion FOCAS runtime DLL. Ensure '{ExpectedTransportDllName}' and controller series DLLs " +
            $"sit in the same directory as '{ExpectedPrimaryDllName}'.",
        EW_HANDLE =>
            "EW_HANDLE / EW_HNDL (-8): Invalid or expired library handle. Never reuse a handle across threads without a lock, " +
            "and re-allocate via cnc_allclibhndl3 after any EW_SOCKET drop.",
        EW_VERSION =>
            "EW_VERSION (-7): CNC/FOCAS library version mismatch.",
        EW_BUSY =>
            "EW_BUSY (-1): CNC processor busy; retry after 100-250 ms.",
        EW_NOOPT =>
            "EW_NOOPT (6): FOCAS2 / Ethernet data window option is not enabled on this FANUC controller.",
        EW_PARAM =>
            "EW_PARAM (9): CNC parameter setting invalid for requested read.",
        _ =>
            $"FOCAS Error ({code}): Non-zero status returned by controller/library."
    };
}

public sealed record DllReadinessReport(
    bool IsReady,
    string ProcessArchitecture,
    string ExpectedPrimaryDll,
    string ExpectedTransportDll,
    string? FoundPrimaryDllPath,
    string? FoundTransportDllPath,
    string PeArchitectureLabel,
    string DiagnosticMessage);
