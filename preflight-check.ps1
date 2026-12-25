<#
.SYNOPSIS
  Zero-dependency shop-floor preflight check for FANUC FOCAS2 over Ethernet (TCP 8193)
  and local FWLIB64.dll / FWLIB32.dll PE bitness verification.

.EXAMPLE
  .\preflight-check.ps1 -Ip 192.168.1.100
  .\preflight-check.ps1 -Ip 192.168.1.100 -Port 8193 -DllDir C:\focas\lib64
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Ip,

    [Parameter(Position = 1)]
    [ValidateRange(1, 65535)]
    [int]$Port = 8193,

    [ValidateRange(200, 60000)]
    [int]$TimeoutMs = 3000,

    [string]$DllDir = "."
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-PeArchitecture {
    param([string]$FilePath)
    try {
        $bytes = [System.IO.File]::ReadAllBytes($FilePath)
        if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
            return "not-a-pe-dll"
        }
        $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
        if ($peOffset -le 0 -or ($peOffset + 6) -gt $bytes.Length) {
            return "invalid-pe-header"
        }
        $machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
        switch ($machine) {
            0x8664 { return "x64 (0x8664)" }
            0x014C { return "x86 (0x014C)" }
            0xAA64 { return "ARM64 (0xAA64)" }
            default { return ("0x{0:X4}" -f $machine) }
        }
    }
    catch {
        return "unreadable"
    }
}

Write-Host "=== aiot.do FANUC FOCAS2 Ethernet Preflight ===" -ForegroundColor Cyan
$osBits = if ([Environment]::Is64BitOperatingSystem) { "64-bit OS" } else { "32-bit OS" }
Write-Host ("Host Environment : {0} | Checking CNC {1}:{2}" -f $osBits, $Ip, $Port)

# 1. Optional ICMP Ping (informational only; plant VLANs often drop ICMP while allowing TCP 8193)
$pingOk = $false
try {
    $ping = New-Object System.Net.NetworkInformation.Ping
    $reply = $ping.Send($Ip, [Math]::Min($TimeoutMs, 2000))
    if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
        $pingOk = $true
        Write-Host ("[1/3] ICMP Ping  : PASS ({0} ms)" -f $reply.RoundtripTime) -ForegroundColor Green
    }
    else {
        Write-Host ("[1/3] ICMP Ping  : WARN ({0} - some shop-floor VLANs block ICMP; testing TCP {1} next)" -f $reply.Status, $Port) -ForegroundColor Yellow
    }
}
catch {
    Write-Host ("[1/3] ICMP Ping  : WARN ({0})" -f $_.Exception.Message) -ForegroundColor Yellow
}

# 2. Authoritative TCP 8193 socket handshake test (always closes cleanly)
$tcpOk = $false
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$tcpClient = New-Object System.Net.Sockets.TcpClient
try {
    $connectTask = $tcpClient.ConnectAsync($Ip, $Port)
    if ($connectTask.Wait($TimeoutMs) -and $tcpClient.Connected) {
        $sw.Stop()
        $tcpOk = $true
        Write-Host ("[2/3] TCP {0,-6} : PASS (connected in {1:N1} ms)" -f $Port, $sw.Elapsed.TotalMilliseconds) -ForegroundColor Green
    }
    else {
        $sw.Stop()
        Write-Host ("[2/3] TCP {0,-6} : FAIL (timed out after {1} ms)" -f $Port, $TimeoutMs) -ForegroundColor Red
        Write-Host "      -> Verify Embedded Ethernet / Fast Ethernet IP, subnet, and FOCAS port 8193 on the CNC." -ForegroundColor DarkYellow
    }
}
catch {
    $sw.Stop()
    $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
    Write-Host ("[2/3] TCP {0,-6} : FAIL ({1})" -f $Port, $inner) -ForegroundColor Red
}
finally {
    $tcpClient.Close()
}

# 3. Local user-supplied FANUC FOCAS2 DLL bitness check
$resolvedDir = Resolve-Path -Path $DllDir -ErrorAction SilentlyContinue
if (-not $resolvedDir) {
    Write-Host ("[3/3] DLL Folder : WARN (directory '{0}' not found)" -f $DllDir) -ForegroundColor Yellow
}
else {
    $dirPath = $resolvedDir.Path
    $fw64 = Join-Path $dirPath "FWLIB64.dll"
    $fwe64 = Join-Path $dirPath "fwlibe64.dll"
    $fw32 = Join-Path $dirPath "FWLIB32.dll"
    $fwe32 = Join-Path $dirPath "fwlibe1.dll"

    if (Test-Path $fw64) {
        $arch = Get-PeArchitecture -FilePath $fw64
        $hasTransport = Test-Path $fwe64
        if ($hasTransport -and $arch -eq "x64 (0x8664)") {
            Write-Host ("[3/3] x64 DLLs   : PASS (FWLIB64.dll [{0}] + fwlibe64.dll present in '{1}')" -f $arch, $dirPath) -ForegroundColor Green
        }
        else {
            Write-Host ("[3/3] x64 DLLs   : WARN (FWLIB64.dll [{0}], fwlibe64.dll present={1})" -f $arch, $hasTransport) -ForegroundColor Yellow
        }
    }
    elseif (Test-Path $fw32) {
        $arch = Get-PeArchitecture -FilePath $fw32
        $hasTransport = Test-Path $fwe32
        Write-Host ("[3/3] x86 DLLs   : INFO (FWLIB32.dll [{0}], fwlibe1.dll present={1} — run dotnet with -r win-x86)" -f $arch, $hasTransport) -ForegroundColor Yellow
    }
    else {
        Write-Host ("[3/3] FOCAS DLLs : INFO (no FWLIB64.dll or FWLIB32.dll in '{0}' yet — drop your licensed FANUC DLLs here before running live poll)" -f $dirPath) -ForegroundColor Cyan
    }
}

Write-Host ""
Write-Host "Reference Guide: https://aiot.do/en/docs/fanuc-cnc-overview" -ForegroundColor Gray
if (-not $tcpOk) { exit 1 }
exit 0
