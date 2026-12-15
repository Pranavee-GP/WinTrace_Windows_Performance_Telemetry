<#
.SYNOPSIS
    Exports CPU/Disk/Process metrics from a Windows .etl trace using wpaexporter
    and ingests the exported CSV directly into the WinTrace C++ SQLite engine.
.EXAMPLE
    .\export_wpa_metrics.ps1 -EtlPath ".\captures\post_update.etl" -RunId "post_update_etw"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$EtlPath,

    [Parameter(Mandatory = $true)]
    [string]$RunId,

    [string]$WpaProfile = "WinTraceExport.wpaProfile",
    [string]$OutDir = ".\captures\wpa_export",
    [string]$WinTraceExe = "..\..\build\Release\wintrace.exe",
    [string]$DbPath = ".\data\wintrace.db"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if (-not (Get-Command wpaexporter.exe -ErrorAction SilentlyContinue)) {
    throw "wpaexporter.exe not found. Install Windows Assessment and Deployment Kit (Windows Performance Toolkit)."
}

Write-Host "[WinTrace] Exporting WPA tables from $EtlPath..." -ForegroundColor Cyan
& wpaexporter.exe -i $EtlPath -profile $WpaProfile -outputfolder $OutDir -delimiter ","

$CsvFiles = Get-ChildItem -Path $OutDir -Filter "*.csv"
foreach ($Csv in $CsvFiles) {
    Write-Host "[WinTrace] Ingesting $($Csv.FullName) into $DbPath (run_id=$RunId)..." -ForegroundColor Green
    & $WinTraceExe ingest --input $Csv.FullName --run-id $RunId --db $DbPath
}
