using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Text.Json;

namespace AiotFocasStarter;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (!CliOptions.TryParse(args, out CliOptions? options, out string? parseError))
        {
            if (!string.IsNullOrEmpty(parseError))
            {
                Console.Error.WriteLine($"Error: {parseError}");
                Console.Error.WriteLine();
            }

            PrintUsage();
            return string.IsNullOrEmpty(parseError) ? 0 : 2;
        }

        // Stage 1: Zero-DLL TCP 8193 socket reachability preflight.
        TcpPreflightResult tcpResult = await ProbeTcpPortAsync(
            options.IpAddress,
            options.Port,
            TimeSpan.FromSeconds(options.TimeoutSeconds));

        // Stage 2: User-supplied FANUC FOCAS2 DLL & PE bitness verification.
        FocasNative.ConfigureResolver(options.DllDirectory);
        DllReadinessReport dllReport = FocasNative.InspectDllReadiness(options.DllDirectory);

        if (options.PreflightOnly)
        {
            RenderOutput(options, tcpResult, dllReport, telemetry: null);
            return tcpResult.Reachable ? 0 : 1;
        }

        if (!tcpResult.Reachable)
        {
            RenderOutput(options, tcpResult, dllReport, telemetry: null);
            return 1;
        }

        if (!dllReport.IsReady)
        {
            RenderOutput(options, tcpResult, dllReport, telemetry: null);
            return 3;
        }

        // Stage 3: Read-only FOCAS2 diagnostic poll (guaranteed handle release in finally).
        TelemetrySnapshot snapshot = PollReadOnlyTelemetry(options);
        RenderOutput(options, tcpResult, dllReport, snapshot);
        return snapshot.Connected && snapshot.ErrorCode == FocasNative.EW_OK ? 0 : 4;
    }

    private static async Task<TcpPreflightResult> ProbeTcpPortAsync(string host, ushort port, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        using var client = new TcpClient();
        using var cts = new CancellationTokenSource(timeout);

        try
        {
            await client.ConnectAsync(host, port, cts.Token);
            sw.Stop();
            return new TcpPreflightResult(
                Reachable: true,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                Detail: $"TCP handshake to {host}:{port} succeeded in {sw.Elapsed.TotalMilliseconds:F1} ms.");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new TcpPreflightResult(
                Reachable: false,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                Detail: $"Timed out after {timeout.TotalSeconds:F1}s connecting to {host}:{port}. " +
                        "Verify CNC Embedded/Fast Ethernet IP, subnet mask, FOCAS port 8193, and shop-floor VLAN firewall.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new TcpPreflightResult(
                Reachable: false,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                Detail: $"TCP connect to {host}:{port} failed ({ex.GetType().Name}): {ex.Message}");
        }
    }

    private static TelemetrySnapshot PollReadOnlyTelemetry(CliOptions options)
    {
        ushort handle = 0;
        bool handleAllocated = false;

        try
        {
            short rcAlloc = FocasNative.cnc_allclibhndl3(
                options.IpAddress,
                options.Port,
                options.TimeoutSeconds,
                out handle);

            if (rcAlloc != FocasNative.EW_OK)
            {
                return TelemetrySnapshot.Failure("cnc_allclibhndl3", rcAlloc);
            }

            handleAllocated = true;

            short rcStat = FocasNative.cnc_statinfo(handle, out FocasNative.OdbSt stat);
            if (rcStat != FocasNative.EW_OK)
            {
                return TelemetrySnapshot.Failure("cnc_statinfo", rcStat, connected: true);
            }

            short rcActs = FocasNative.cnc_acts(handle, out FocasNative.OdbAct spindle);
            int? spindleRpm = rcActs == FocasNative.EW_OK ? spindle.Data : null;
            string? spindleNote = rcActs == FocasNative.EW_OK
                ? null
                : $"cnc_acts returned {FocasNative.DescribeError(rcActs)}";

            const int MaxAlarms = 10;
            short alarmCount = MaxAlarms;
            var alarmBuffer = new FocasNative.OdbAlmMsg2[MaxAlarms];
            for (int i = 0; i < MaxAlarms; i++)
            {
                alarmBuffer[i].AlmMsg = new byte[64];
            }

            short rcAlm = FocasNative.cnc_rdalmmsg2(handle, type: -1, ref alarmCount, alarmBuffer);
            var alarms = new List<AlarmEntry>();
            string? alarmNote = null;

            if (rcAlm == FocasNative.EW_OK)
            {
                int safeCount = Math.Clamp((int)alarmCount, 0, MaxAlarms);
                for (int i = 0; i < safeCount; i++)
                {
                    alarms.Add(new AlarmEntry(
                        AlarmNumber: alarmBuffer[i].AlmNo,
                        AlarmType: alarmBuffer[i].Type,
                        Axis: alarmBuffer[i].Axis,
                        Message: alarmBuffer[i].GetMessageText()));
                }
            }
            else
            {
                alarmNote = $"cnc_rdalmmsg2 returned {FocasNative.DescribeError(rcAlm)}";
            }

            return new TelemetrySnapshot(
                Connected: true,
                FailedStep: null,
                ErrorCode: FocasNative.EW_OK,
                ErrorDetail: null,
                ModeCode: stat.Aut,
                ModeLabel: FocasNative.FormatMode(stat.Aut),
                RunCode: stat.Run,
                RunLabel: FocasNative.FormatRunStatus(stat.Run),
                EmergencyCode: stat.Emergency,
                EmergencyLabel: FocasNative.FormatEmergency(stat.Emergency),
                AlarmFlag: stat.Alarm,
                MotionFlag: stat.Motion,
                MstbFlag: stat.Mstb,
                SpindleRpm: spindleRpm,
                SpindleNote: spindleNote,
                ActiveAlarms: alarms,
                AlarmNote: alarmNote);
        }
        catch (DllNotFoundException ex)
        {
            return new TelemetrySnapshot(
                Connected: false,
                FailedStep: "P/Invoke DllLoad",
                ErrorCode: FocasNative.EW_NODLL,
                ErrorDetail: $"DllNotFoundException: {ex.Message}. {FocasNative.DescribeError(FocasNative.EW_NODLL)}",
                ModeCode: null, ModeLabel: null, RunCode: null, RunLabel: null,
                EmergencyCode: null, EmergencyLabel: null, AlarmFlag: null,
                MotionFlag: null, MstbFlag: null, SpindleRpm: null, SpindleNote: null,
                ActiveAlarms: Array.Empty<AlarmEntry>(), AlarmNote: null);
        }
        catch (BadImageFormatException ex)
        {
            return new TelemetrySnapshot(
                Connected: false,
                FailedStep: "P/Invoke BitnessCheck",
                ErrorCode: FocasNative.EW_NODLL,
                ErrorDetail: $"BadImageFormatException (32-bit vs 64-bit DLL mismatch): {ex.Message}. " +
                             $"Process is {(Environment.Is64BitProcess ? "x64" : "x86")}, expecting {FocasNative.ExpectedPrimaryDllName}.",
                ModeCode: null, ModeLabel: null, RunCode: null, RunLabel: null,
                EmergencyCode: null, EmergencyLabel: null, AlarmFlag: null,
                MotionFlag: null, MstbFlag: null, SpindleRpm: null, SpindleNote: null,
                ActiveAlarms: Array.Empty<AlarmEntry>(), AlarmNote: null);
        }
        finally
        {
            if (handleAllocated)
            {
                _ = FocasNative.cnc_freelibhndl(handle);
            }
        }
    }

    private static void RenderOutput(
        CliOptions options,
        TcpPreflightResult tcp,
        DllReadinessReport dll,
        TelemetrySnapshot? telemetry)
    {
        if (options.JsonOutput)
        {
            var payload = new
            {
                timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
                target = new { ip = options.IpAddress, port = options.Port, timeoutSeconds = options.TimeoutSeconds },
                preflightTcp = tcp,
                focasDllReadiness = dll,
                telemetry
            };

            Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
            return;
        }

        Console.WriteLine("=== aiot.do FANUC FOCAS2 Ethernet Diagnostic Starter ===");
        Console.WriteLine($"Target CNC         : {options.IpAddress}:{options.Port} (timeout {options.TimeoutSeconds}s)");
        Console.WriteLine($"[1/3] TCP Preflight: {(tcp.Reachable ? "PASS" : "FAIL")} — {tcp.Detail}");
        Console.WriteLine($"[2/3] DLL Readiness: {(dll.IsReady ? "PASS" : "WARN")} — {dll.DiagnosticMessage}");

        if (options.PreflightOnly)
        {
            Console.WriteLine("[3/3] FOCAS Poll   : SKIPPED (--preflight-only)");
            return;
        }

        if (telemetry is null)
        {
            Console.WriteLine("[3/3] FOCAS Poll   : ABORTED (fix preflight/DLL check above first)");
            Console.WriteLine("Docs & Troubleshooting: https://aiot.do/en/docs/fanuc-cnc-overview");
            return;
        }

        if (!telemetry.Connected || telemetry.ErrorCode != FocasNative.EW_OK)
        {
            Console.WriteLine($"[3/3] FOCAS Poll   : FAIL at {telemetry.FailedStep}");
            Console.WriteLine($"      Diagnostic   : {telemetry.ErrorDetail}");
            Console.WriteLine("      Field Guide  : https://aiot.do/en/docs/fanuc-cnc-troubleshooting");
            return;
        }

        Console.WriteLine("[3/3] FOCAS Poll   : PASS (read-only snapshot, handle cleanly released)");
        Console.WriteLine($"      CNC Mode     : {telemetry.ModeLabel} (aut={telemetry.ModeCode})");
        Console.WriteLine($"      Cycle Status : {telemetry.RunLabel} (run={telemetry.RunCode})");
        Console.WriteLine($"      E-Stop       : {telemetry.EmergencyLabel} (emg={telemetry.EmergencyCode})");
        Console.WriteLine($"      Alarm Summary: {(telemetry.AlarmFlag == 0 ? "CLEAR (0)" : $"ACTIVE (flag={telemetry.AlarmFlag})")}");
        Console.WriteLine($"      Spindle Speed: {(telemetry.SpindleRpm.HasValue ? $"{telemetry.SpindleRpm.Value} RPM" : telemetry.SpindleNote)}");

        if (telemetry.AlarmNote is not null)
        {
            Console.WriteLine($"      Alarms Note  : {telemetry.AlarmNote}");
        }
        else if (telemetry.ActiveAlarms.Count == 0)
        {
            Console.WriteLine("      Active Alarms: (none)");
        }
        else
        {
            Console.WriteLine($"      Active Alarms: {telemetry.ActiveAlarms.Count} returned");
            foreach (AlarmEntry alm in telemetry.ActiveAlarms)
            {
                string axisTag = alm.Axis > 0 ? $" [Axis {alm.Axis}]" : string.Empty;
                Console.WriteLine($"        - #{alm.AlarmNumber} (type={alm.AlarmType}){axisTag}: {alm.Message}");
            }
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("aiot-focas-starter — Clean-room .NET 8 FANUC FOCAS2 Ethernet Diagnostic CLI");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  dotnet run -- <cnc-ip> [options]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --ip <ip>           Target FANUC CNC IPv4 address or hostname");
        Console.WriteLine("  --port <port>       FOCAS Ethernet TCP port (default: 8193)");
        Console.WriteLine("  --timeout <sec>     Socket & FOCAS timeout in seconds (default: 10)");
        Console.WriteLine("  --dll-dir <dir>     Directory containing your licensed FWLIB64.dll / FWLIB32.dll");
        Console.WriteLine("  --preflight-only    Test TCP 8193 reachability and local DLL bitness without calling FOCAS");
        Console.WriteLine("  --json              Emit structured JSON output for scripts / Node-RED / MES pipelines");
        Console.WriteLine("  -h, --help          Show this help message");
        Console.WriteLine();
        Console.WriteLine("Examples:");
        Console.WriteLine("  dotnet run -- 192.168.1.100 --preflight-only");
        Console.WriteLine("  dotnet run -- 192.168.1.100 --port 8193 --dll-dir C:\\focas\\lib64");
        Console.WriteLine("  dotnet run -- 192.168.1.100 --json");
        Console.WriteLine();
        Console.WriteLine("Guides & Protocol Reference: https://aiot.do/en/docs/fanuc-cnc-overview");
    }
}

public sealed record CliOptions(
    string IpAddress,
    ushort Port,
    int TimeoutSeconds,
    string? DllDirectory,
    bool PreflightOnly,
    bool JsonOutput)
{
    public static bool TryParse(
        string[] args,
        [NotNullWhen(true)] out CliOptions? options,
        out string? error)
    {
        options = null;
        error = null;

        if (args.Length == 0)
        {
            error = "Missing target CNC IP address.";
            return false;
        }

        string? ip = null;
        ushort port = 8193;
        int timeout = 10;
        string? dllDir = null;
        bool preflightOnly = false;
        bool json = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    return false;

                case "--preflight-only":
                    preflightOnly = true;
                    break;

                case "--json":
                    json = true;
                    break;

                case "--ip":
                    if (i + 1 >= args.Length)
                    {
                        error = "Missing value after --ip.";
                        return false;
                    }
                    ip = args[++i];
                    break;

                case "--port":
                    if (i + 1 >= args.Length || !ushort.TryParse(args[++i], out port) || port == 0)
                    {
                        error = "Invalid --port value (expected 1..65535, default 8193).";
                        return false;
                    }
                    break;

                case "--timeout":
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out timeout) || timeout <= 0 || timeout > 300)
                    {
                        error = "Invalid --timeout value (expected 1..300 seconds).";
                        return false;
                    }
                    break;

                case "--dll-dir":
                    if (i + 1 >= args.Length)
                    {
                        error = "Missing directory path after --dll-dir.";
                        return false;
                    }
                    dllDir = args[++i];
                    break;

                default:
                    if (arg.StartsWith('-'))
                    {
                        error = $"Unknown option '{arg}'.";
                        return false;
                    }
                    if (ip is not null)
                    {
                        error = $"Unexpected extra argument '{arg}'.";
                        return false;
                    }
                    ip = arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(ip))
        {
            error = "Missing target CNC IP address.";
            return false;
        }

        options = new CliOptions(ip.Trim(), port, timeout, dllDir, preflightOnly, json);
        return true;
    }
}

public sealed record TcpPreflightResult(bool Reachable, double LatencyMs, string Detail);

public sealed record AlarmEntry(int AlarmNumber, short AlarmType, short Axis, string Message);

public sealed record TelemetrySnapshot(
    bool Connected,
    string? FailedStep,
    short ErrorCode,
    string? ErrorDetail,
    short? ModeCode,
    string? ModeLabel,
    short? RunCode,
    string? RunLabel,
    short? EmergencyCode,
    string? EmergencyLabel,
    short? AlarmFlag,
    short? MotionFlag,
    short? MstbFlag,
    int? SpindleRpm,
    string? SpindleNote,
    IReadOnlyList<AlarmEntry> ActiveAlarms,
    string? AlarmNote)
{
    public static TelemetrySnapshot Failure(string step, short code, bool connected = false) =>
        new(
            Connected: connected,
            FailedStep: step,
            ErrorCode: code,
            ErrorDetail: FocasNative.DescribeError(code),
            ModeCode: null, ModeLabel: null,
            RunCode: null, RunLabel: null,
            EmergencyCode: null, EmergencyLabel: null,
            AlarmFlag: null, MotionFlag: null, MstbFlag: null,
            SpindleRpm: null, SpindleNote: null,
            ActiveAlarms: Array.Empty<AlarmEntry>(),
            AlarmNote: null);
}
