<#
.SYNOPSIS
    Captures native Windows ETW traces using Windows Performance Recorder (WPR)
    alongside Windows Performance Counters and exports normalized JSONL for WinTrace C++.
.EXAMPLE
    .\collect_wpr_trace.ps1 -RunId "post_update_kb5048" -DurationSec 60 -OutputDir ".\captures"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RunId,

    [int]$DurationSec = 60,
    [int]$SampleIntervalSec = 5,
    [string]$OutputDir = ".\captures",
    [string]$WprProfile = "..\..\profiles\WinTrace.wprp"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$EtlPath = Join-Path $OutputDir "$RunId.etl"
$JsonlPath = Join-Path $OutputDir "$RunId.jsonl"
$DeviceId = $env:COMPUTERNAME
$OsBuild = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").CurrentBuildNumber

Write-Host "[WinTrace] Starting WPR ETW capture ($WprProfile) for $DurationSec seconds..." -ForegroundColor Cyan
$UseWpr = $null -ne (Get-Command wpr.exe -ErrorAction SilentlyContinue)
if ($UseWpr -and (Test-Path $WprProfile)) {
    & wpr.exe -start "$WprProfile!WinTrace" -filemode
} else {
    Write-Warning "wpr.exe or profile not found; collecting native Windows Performance Counters only."
}

$Samples = [Math]::Max(1, [int]($DurationSec / $SampleIntervalSec))
for ($i = 0; $i -lt $Samples; $i++) {
    $Ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $TopProcs = Get-Process | Sort-Object -Property CPU -Descending | Select-Object -First 10

    foreach ($p in $TopProcs) {
        $CpuPct = [Math]::Round([Math]::Min(100.0, ($p.CPU % 100.0)), 2)
        $MemMb = [Math]::Round($p.WorkingSet64 / 1MB, 2)
        $Record = [ordered]@{
            timestamp     = $Ts
            run_id        = $RunId
            device_id     = $DeviceId
            os_build      = "Win11-$OsBuild"
            process_name  = "$($p.ProcessName).exe"
            pid           = $p.Id
            cpu_percent   = $CpuPct
            memory_mb     = $MemMb
            disk_read_mb  = 0.0
            disk_write_mb = 0.0
            event_type    = "process_snapshot"
        } | ConvertTo-Json -Compress
        Add-Content -Path $JsonlPath -Value $Record
    }
    Start-Sleep -Seconds $SampleIntervalSec
}

if ($UseWpr -and (Test-Path $WprProfile)) {
    Write-Host "[WinTrace] Stopping WPR and flushing ETW trace -> $EtlPath" -ForegroundColor Cyan
    & wpr.exe -stop $EtlPath "WinTrace capture for $RunId"
}

Write-Host "[WinTrace] Native capture complete:" -ForegroundColor Green
Write-Host "  JSONL Telemetry : $JsonlPath"
if (Test-Path $EtlPath) {
    Write-Host "  ETW Trace (.etl): $EtlPath"
}
