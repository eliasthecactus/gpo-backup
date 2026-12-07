<#
.SYNOPSIS
    Registers (or updates) the scheduled task that runs GpoBackup.ps1.

.DESCRIPTION
    Uses Schedule.IntervalHours and Schedule.StartTime from config.psd1.
    Runs as SYSTEM by default (on a DC this can read every GPO). Use -GmsaAccount
    to run it as a group managed service account instead, e.g. on a member server.
    Also locks down the secrets folder (token / SSH key) to SYSTEM, Administrators
    and the gMSA.

.EXAMPLE
    .\Install-GpoBackupTask.ps1
    .\Install-GpoBackupTask.ps1 -RunNow
    .\Install-GpoBackupTask.ps1 -GmsaAccount 'CONTOSO\gmsa-gpobackup$'
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.psd1'),
    [string]$TaskName = 'GPO Backup',
    [string]$GmsaAccount = '',
    [switch]$RunNow
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config file not found: $ConfigPath" }
$config = Import-PowerShellDataFile -LiteralPath $ConfigPath
$schedule = if ($config.ContainsKey('Schedule')) { $config.Schedule } else { @{} }
$hours = if ($schedule.IntervalHours) { [int]$schedule.IntervalHours } else { 4 }
$startText = if ($schedule.StartTime) { [string]$schedule.StartTime } else { '06:00' }
$basePath = if ($config.BasePath) { $config.BasePath } else { $PSScriptRoot }
$scriptPath = Join-Path $PSScriptRoot 'GpoBackup.ps1'

if (-not (Test-Path -LiteralPath $scriptPath)) { throw "GpoBackup.ps1 not found next to this script." }
if ($hours -lt 1) { throw 'Schedule.IntervalHours must be 1 or more.' }

$start = [datetime]::Today.Add([timespan]::Parse($startText))

if ($hours -ge 24) {
    if ($hours % 24 -ne 0) { throw 'Schedule.IntervalHours of 24 or more must be a multiple of 24 (whole days).' }
    $trigger = New-ScheduledTaskTrigger -Daily -DaysInterval ($hours / 24) -At $start
    $when = "every $($hours / 24) day(s) at $startText"
}
else {
    $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours $hours)
    $when = "every $hours hour(s), starting $startText"
}

$arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ConfigPath "{1}"' -f $scriptPath, (Resolve-Path -LiteralPath $ConfigPath).Path
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments -WorkingDirectory $PSScriptRoot

if ($GmsaAccount) {
    $principal = New-ScheduledTaskPrincipal -UserId $GmsaAccount -LogonType Password -RunLevel Highest
    $who = $GmsaAccount
}
else {
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $who = 'SYSTEM'
}

$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'Backs up all GPOs, tracks changes, pushes to Git and builds an HTML report (GpoBackup.ps1).' -Force | Out-Null

Write-Host "Scheduled task '$TaskName' registered: runs as $who, $when."

# The task runs with high privileges (SYSTEM on a DC). Anyone who can change the script
# could run code as that account, so only SYSTEM, Administrators (and the gMSA) get access.
function Set-RestrictedAcl {
    param([string]$Path, [string]$GmsaRight)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $grants = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    if ($GmsaAccount) { $grants += "${GmsaAccount}:(OI)(CI)$GmsaRight" }
    $icaclsArgs = @($Path, '/inheritance:r') + @($grants | ForEach-Object { '/grant:r'; $_ })
    & icacls.exe @icaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "icacls on $Path failed (exit $LASTEXITCODE)." }
    else { Write-Host "Access to $Path restricted to SYSTEM and Administrators$(if ($GmsaAccount) { " and $GmsaAccount ($GmsaRight)" })." }
}

Set-RestrictedAcl -Path $PSScriptRoot -GmsaRight 'RX'
if ((Resolve-Path -LiteralPath $basePath -ErrorAction SilentlyContinue).Path -ne (Resolve-Path -LiteralPath $PSScriptRoot).Path) {
    Set-RestrictedAcl -Path $basePath -GmsaRight 'M'
}
elseif ($GmsaAccount) {
    # Script folder is also the base folder: the gMSA must be able to write data, report and logs.
    foreach ($sub in 'data', 'report', 'logs') {
        $p = Join-Path $basePath $sub
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p | Out-Null }
        & icacls.exe $p /grant:r "${GmsaAccount}:(OI)(CI)M" | Out-Null
    }
    Write-Host "$GmsaAccount can write data, report and logs."
}
Set-RestrictedAcl -Path (Join-Path $basePath 'secrets') -GmsaRight 'RX'

if ($RunNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Task started. Log: $(Join-Path $basePath 'logs')"
}
