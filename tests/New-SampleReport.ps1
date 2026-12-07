<#
.SYNOPSIS
    Builds the example report (docs/index.html) from fictional data.

.DESCRIPTION
    Simulates four weeks of a fictional domain (contoso.local): a first snapshot and
    a series of changes. Every change runs through the real change detection
    (Compare-GpoState), health checks and report builder of GpoBackup.ps1, so the
    example shows exactly what the script produces. Nothing here touches a domain.
#>
param(
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'docs/index.html')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'GpoBackup.ps1')

function Copy-Data($o) { ConvertTo-Json -InputObject $o -Depth 12 | ConvertFrom-Json }

$dc = 'DC=contoso,DC=local'
$ids = @{
    ddp      = '31b2f340-016d-11d2-945f-00c04fb984f9'
    ddcp     = '6ac1786c-016f-11d2-945f-00c04fb984f9'
    win11    = '4c7e0d2a-9b1f-4e57-a3c2-1d8f6b0e9a11'
    srv      = '8a2f5b6c-3d4e-4f10-9b7a-2c1d0e8f7a22'
    drives   = 'b3e1c9d4-5a6f-4b2e-8c1d-3e4f5a6b7c33'
    printers = 'c5d6e7f8-1a2b-4c3d-9e4f-5a6b7c8d9e44'
    bitlock  = 'd7e8f9a0-2b3c-4d5e-8f6a-7b8c9d0e1f55'
    edge     = 'e9f0a1b2-3c4d-4e5f-9a6b-8c9d0e1f2a66'
    wufb     = 'f1a2b3c4-4d5e-4f6a-8b7c-9d0e1f2a3b77'
    kiosk    = '0a1b2c3d-5e6f-4a7b-9c8d-0e1f2a3b4c88'
    finance  = '1b2c3d4e-6f7a-4b8c-8d9e-1f2a3b4c5d99'
    proxy    = '2c3d4e5f-7a8b-4c9d-9e0f-2a3b4c5d6eaa'
    firewall = '3d4e5f6a-8b9c-4d0e-8f1a-3b4c5d6e7fbb'
    web      = '4e5f6a7b-9c0d-4e1f-9a2b-4c5d6e7f8acc'
    bern     = '5f6a7b8c-0d1e-4f2a-8b3c-5d6e7f8a9bdd'
    java     = '6a7b8c9d-1e2f-4a3b-9c4d-6e7f8a9b0cee'
}
$missingGpo = '9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4eff'

function P($trustee, $type, $permission, $denied = $false) {
    [ordered]@{ trustee = $trustee; sid = ''; type = $type; permission = $permission; denied = $denied; inherited = $false }
}
$stdPerms = @(
    (P 'CONTOSO\Domain Admins' 'Group' 'GpoEditDeleteModifySecurity'),
    (P 'CONTOSO\Enterprise Admins' 'Group' 'GpoEditDeleteModifySecurity'),
    (P 'NT AUTHORITY\Authenticated Users' 'WellKnownGroup' 'GpoApply'),
    (P 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS' 'WellKnownGroup' 'GpoRead'),
    (P 'NT AUTHORITY\SYSTEM' 'WellKnownGroup' 'GpoEditDeleteModifySecurity')
)
function G($key, $name, $uv, $cv, $created, $modified, $status = 'AllSettingsEnabled', $wmi = $null, $desc = '') {
    [ordered]@{
        id = $ids[$key]; name = $name; domain = 'contoso.local'; status = $status; description = $desc; owner = 'CONTOSO\Domain Admins'
        created = $created; modified = $modified
        userVersionAd = $uv; userVersionSysvol = $uv; computerVersionAd = $cv; computerVersionSysvol = $cv
        wmiFilter = $wmi; permissions = $stdPerms; links = @(); deleted = $false; deletedDetected = $null
    }
}
function L($key, $order, $enabled = $true, $enforced = $false) {
    $id = if ($ids.ContainsKey($key)) { $ids[$key] } else { $key }
    [ordered]@{ gpoId = $id; order = $order; enabled = $enabled; enforced = $enforced }
}
function S($dn, $type, $links, $block = $false) {
    $path = if ($type -eq 'Site') { 'Site: ' + (($dn -split ',')[0] -replace '^CN=', '') } else { ConvertTo-SomPath $dn }
    [ordered]@{ dn = $dn; path = $path; type = $type; blockInheritance = $block; changed = '2026-11-02T08:00:00Z'; links = @($links) }
}

# ---------------------------------------------------------------- initial state
$gpos = @{}
foreach ($g in @(
        (G ddp 'Default Domain Policy' 0 41 '2019-03-11T09:12:00Z' '2026-08-14T13:22:00Z' 'UserSettingsDisabled' $null 'Password and account lockout policy'),
        (G ddcp 'Default Domain Controllers Policy' 0 23 '2019-03-11T09:12:00Z' '2026-06-02T10:05:00Z' 'UserSettingsDisabled'),
        (G win11 'Security Baseline - Windows 11' 0 17 '2024-02-19T14:30:00Z' '2026-10-28T09:41:00Z' 'UserSettingsDisabled' 'Windows 11 clients' 'Microsoft security baseline 24H2, adjusted'),
        (G srv 'Security Baseline - Server 2022' 0 11 '2023-05-04T08:15:00Z' '2026-09-30T16:02:00Z' 'UserSettingsDisabled' 'Server 2022'),
        (G drives 'Drive Mappings' 28 0 '2020-01-13T11:00:00Z' '2026-10-21T07:55:00Z' 'ComputerSettingsDisabled' $null 'GPP drive maps per department'),
        (G printers 'Printer Deployment' 12 0 '2021-09-06T13:45:00Z' '2026-07-11T12:10:00Z' 'ComputerSettingsDisabled'),
        (G edge 'Microsoft Edge Settings' 9 6 '2022-04-25T10:20:00Z' '2026-10-02T15:33:00Z'),
        (G wufb 'Windows Update for Business' 0 8 '2023-01-16T09:00:00Z' '2026-09-12T08:47:00Z' 'UserSettingsDisabled'),
        (G kiosk 'Kiosk Lockdown (Loopback)' 15 5 '2022-11-07T16:10:00Z' '2026-05-19T11:25:00Z'),
        (G finance 'Finance - Restricted Apps' 6 0 '2024-06-03T10:30:00Z' '2026-10-15T14:12:00Z' 'ComputerSettingsDisabled'),
        (G proxy 'Legacy Proxy Settings' 4 0 '2018-10-01T08:00:00Z' '2025-02-03T09:00:00Z' 'AllSettingsEnabled' $null 'Replaced by PAC file, kept for rollback'),
        (G web 'Web Server Hardening' 0 7 '2023-08-21T13:00:00Z' '2026-09-04T10:18:00Z' 'UserSettingsDisabled'),
        (G bern 'Site Bern - Printers' 3 0 '2025-03-10T09:30:00Z' '2026-04-22T13:40:00Z' 'ComputerSettingsDisabled'),
        (G java 'Old Java Settings' 5 2 '2017-06-12T10:00:00Z' '2023-11-30T08:20:00Z'))) {
    $gpos[$g.id] = $g
}
$gpos[$ids.finance].permissions = @(
    (P 'CONTOSO\Domain Admins' 'Group' 'GpoEditDeleteModifySecurity'),
    (P 'CONTOSO\GG-Finance-Users' 'Group' 'GpoApply'),
    (P 'NT AUTHORITY\Authenticated Users' 'WellKnownGroup' 'GpoRead'),
    (P 'NT AUTHORITY\SYSTEM' 'WellKnownGroup' 'GpoEditDeleteModifySecurity')
)

$soms = @(
    (S $dc 'Domain' @((L ddp 1))),
    (S "OU=Domain Controllers,$dc" 'OU' @((L ddcp 1))),
    (S "OU=Clients,$dc" 'OU' @((L win11 1), (L wufb 2), (L edge 3), (L java 4))),
    (S "OU=Laptops,OU=Clients,$dc" 'OU' @()),
    (S "OU=Kiosk,OU=Clients,$dc" 'OU' @((L kiosk 1))),
    (S "OU=Servers,$dc" 'OU' @((L srv 1), (L wufb 2))),
    (S "OU=Web,OU=Servers,$dc" 'OU' @((L web 1), (L $missingGpo 2))),
    (S "OU=Users,$dc" 'OU' @((L drives 1), (L printers 2))),
    (S "OU=Finance,OU=Users,$dc" 'OU' @((L finance 1), (L drives 2))),
    (S "CN=Bern,CN=Sites,CN=Configuration,$dc" 'Site' @((L bern 1)))
)
$wmi = @(
    [ordered]@{ id = 'a1b2c3d4-0000-4000-8000-000000000001'; name = 'Windows 11 clients'; description = 'Workstations running Windows 11'
        queries = @([ordered]@{ namespace = 'root\CIMv2'; query = "SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1 AND Version LIKE '10.0.2%'" })
        author = 'admin-jdoe@contoso.local'; created = '2024-02-19T14:20:00Z'; changed = '2024-02-19T14:20:00Z'
    },
    [ordered]@{ id = 'a1b2c3d4-0000-4000-8000-000000000002'; name = 'Server 2022'; description = ''
        queries = @([ordered]@{ namespace = 'root\CIMv2'; query = "SELECT * FROM Win32_OperatingSystem WHERE ProductType <> 1 AND Version LIKE '10.0.20348%'" })
        author = 'admin-jdoe@contoso.local'; created = '2023-05-04T08:10:00Z'; changed = '2023-05-04T08:10:00Z'
    },
    [ordered]@{ id = 'a1b2c3d4-0000-4000-8000-000000000003'; name = 'Laptops (battery)'; description = 'Devices with a battery'
        queries = @([ordered]@{ namespace = 'root\CIMv2'; query = 'SELECT * FROM Win32_Battery' })
        author = 'luca.rossi@contoso.local'; created = '2025-01-08T10:00:00Z'; changed = '2025-01-08T10:00:00Z'
    }
)

# ---------------------------------------------------------------- settings
# Four GPOs come from the XML fixtures through the real parser, the others are written directly.
$sampleSettings = @{}
function New-S($side, $area, $name, $value) { [ordered]@{ key = $null; side = $side; area = $area; name = $name; value = $value } }
function Set-SampleSettings($gkey, $list) { $l = @($list); Add-SettingKeys $l; $sampleSettings[$ids[$gkey]] = $l }
function Set-SampleSetting($gkey, $side, $area, $name, $value) {
    $id = $ids[$gkey]
    $l = @($sampleSettings[$id])
    $hit = @($l | Where-Object { $_.side -eq $side -and $_.area -eq $area -and $_.name -eq $name })
    if ($hit.Count) { $hit[0].value = $value } else { $l += (New-S $side $area $name $value) }
    Add-SettingKeys $l
    $sampleSettings[$id] = $l
}
function Remove-SampleSetting($gkey, $nameLike) {
    $id = $ids[$gkey]
    $l = @($sampleSettings[$id] | Where-Object { $_.name -notlike $nameLike })
    Add-SettingKeys $l
    $sampleSettings[$id] = $l
}
$fixtures = Join-Path $PSScriptRoot 'fixtures'
foreach ($pair in @(@('ddp', 'default-domain-policy.xml'), @('win11', 'security-baseline.xml'), @('edge', 'microsoft-edge.xml'), @('kiosk', 'preferences.xml'))) {
    $sampleSettings[$ids[$pair[0]]] = ConvertFrom-GpoReportXml ([IO.File]::ReadAllText((Join-Path $fixtures $pair[1])))
}
$at = 'Administrative Templates'; $sec = 'Security Settings'
Set-SampleSettings ddcp @(
    (New-S Computer $sec 'User rights > SeInteractiveLogonRight' 'BUILTIN\Administrators, BUILTIN\Backup Operators, NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS'),
    (New-S Computer $sec 'Security options > Domain controller: LDAP server signing requirements' 'Require signing'),
    (New-S Computer $sec 'Security options > Domain controller: LDAP server channel binding token requirements' 'Always'),
    (New-S Computer 'Advanced Audit Policy' 'Audit Directory Service Changes' 'Success'),
    (New-S Computer 'Advanced Audit Policy' 'Audit Kerberos Authentication Service' 'Success and Failure')
)
Set-SampleSettings srv @(
    (New-S Computer $sec 'Security options > Network security: LAN Manager authentication level' 'Send NTLMv2 response only. Refuse LM & NTLM'),
    (New-S Computer $sec 'Security options > Microsoft network server: Digitally sign communications (always)' 'Enabled'),
    (New-S Computer $sec 'System services > Spooler' 'Disabled'),
    (New-S Computer $at 'Windows Components/Remote Desktop Services/Remote Desktop Session Host/Security > Require use of specific security layer for remote (RDP) connections' 'Enabled; Security Layer: SSL'),
    (New-S Computer $at 'Windows Components/Remote Desktop Services/Remote Desktop Session Host/Security > Require user authentication for remote connections by using Network Level Authentication' 'Enabled')
)
Set-SampleSettings drives @(
    (New-S User 'Preferences: Drive Maps' 'Drive: H:' 'Update; path=\\fs01.contoso.local\home$\%USERNAME%; label=Home; persistent=1; useLetter=1; letter=H'),
    (New-S User 'Preferences: Drive Maps' 'Drive: P:' 'Update; path=\\fs01.contoso.local\projects; label=Projects; useLetter=1; letter=P'),
    (New-S User 'Preferences: Drive Maps' 'Drive: S:' 'Update; path=\\fs01.contoso.local\finance; label=Finance; useLetter=1; letter=S; targeting: Group CONTOSO\GG-Finance-Users')
)
Set-SampleSettings printers @(
    (New-S User 'Preferences: Printers' 'Shared printer: ZH-1OG-Old' 'Update; path=\\print01.contoso.local\ZH-1OG-Old'),
    (New-S User 'Preferences: Printers' 'Shared printer: ZH-2OG-Color' 'Update; path=\\print01.contoso.local\ZH-2OG-Color; default=1; targeting: Site Zurich'),
    (New-S User 'Preferences: Printers' 'Shared printer: ZH-3OG-BW' 'Update; path=\\print01.contoso.local\ZH-3OG-BW; targeting: Site Zurich')
)
Set-SampleSettings wufb @(
    (New-S Computer $at 'Windows Components/Windows Update/Manage end user experience > Configure Automatic Updates' 'Enabled; Configure automatic updating: 4 - Auto download and schedule the install; Scheduled install day: 0 - Every day; Scheduled install time: 03:00'),
    (New-S Computer $at 'Windows Components/Windows Update/Manage updates offered from Windows Update > Select when Quality Updates are received' 'Enabled; After a quality update is released, defer receiving it for this many days: 7'),
    (New-S Computer $at 'Windows Components/Windows Update/Manage updates offered from Windows Update > Select the target Feature Update version' 'Enabled; Which Windows product version would you like to receive feature updates for? e.g., Windows 10: Windows 11; Target Version for Feature Updates: 24H2')
)
Set-SampleSettings finance @(
    (New-S User $at "System > Don't run specified Windows applications" 'Enabled; List of disallowed applications: winword.exe /safe, teamviewer.exe, anydesk.exe'),
    (New-S User $at 'Windows Components/File Explorer > Remove "Map Network Drive" and "Disconnect Network Drive"' 'Enabled')
)
Set-SampleSettings proxy @(
    (New-S User $at 'Windows Components/Internet Explorer > Prevent changing proxy settings' 'Enabled'),
    (New-S User $at 'Extra registry settings > Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer' 'proxy.contoso.local:8080'),
    (New-S User $at 'Extra registry settings > Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyOverride' '*.contoso.local;<local>')
)
Set-SampleSettings web @(
    (New-S Computer $sec 'Security options > Network security: Restrict NTLM: Incoming NTLM traffic' 'Allow all'),
    (New-S Computer $sec 'System services > W3SVC' 'Automatic'),
    (New-S Computer $sec 'System services > FTPSVC' 'Disabled'),
    (New-S Computer 'Advanced Audit Policy' 'Audit File Share' 'Failure')
)
Set-SampleSettings bern @(
    (New-S User 'Preferences: Printers' 'Shared printer: BE-1OG-Color' 'Update; path=\\print02.contoso.local\BE-1OG-Color; default=1')
)
Set-SampleSettings java @(
    (New-S Computer $at 'Extra registry settings > Software\JavaSoft\Java Update\Policy\EnableJavaUpdate' '0'),
    (New-S User $at 'Extra registry settings > Software\JavaSoft\Java Runtime Environment\Deployment\SecurityLevel' 'MEDIUM')
)

# Work on JSON copies, like the script does with the files of the previous run.
$state = Copy-Data ([ordered]@{ gpos = @($gpos.Values); soms = $soms; wmi = $wmi })
$activity = New-Object System.Collections.Generic.List[object]

function Update-GpoLinks {
    foreach ($g in $state.gpos) {
        $list = @()
        foreach ($s in $state.soms) {
            foreach ($l in @($s.links)) {
                if ($l.gpoId -eq $g.id) {
                    $list += [pscustomobject]([ordered]@{ som = $s.path; somDn = $s.dn; somType = $s.type; order = $l.order; enabled = $l.enabled; enforced = $l.enforced })
                }
            }
        }
        $g.links = @($list | Sort-Object { "$($_.som)|$($_.order)" })
    }
}
function Get-Gpo($key) { @($state.gpos | Where-Object { $_.id -eq $ids[$key] })[0] }
function Get-Som($dn) { @($state.soms | Where-Object { $_.dn -eq $dn })[0] }
function Edit-Gpo($key, $time, [hashtable]$set = @{}, [int]$user = 0, [int]$computer = 0) {
    $g = Get-Gpo $key
    foreach ($k in $set.Keys) { $g.$k = $set[$k] }
    if ($user) { $g.userVersionAd += $user; $g.userVersionSysvol += $user }
    if ($computer) { $g.computerVersionAd += $computer; $g.computerVersionSysvol += $computer }
    $g.modified = $time
}
function Set-Links($dn, $time, $links, $block = $null) {
    $s = Get-Som $dn
    $s.links = @($links | ForEach-Object { [pscustomobject]$_ })
    if ($null -ne $block) { $s.blockInheritance = $block }
    $s.changed = $time
}
function Invoke-Run($runIso, $by, [scriptblock]$change) {
    $prev = Copy-Data $state
    $prevSettings = @{}
    foreach ($k in @($sampleSettings.Keys)) { $prevSettings[$k] = Copy-Data @($sampleSettings[$k]) }
    & $change
    Update-GpoLinks
    $prevGpos = @{}; foreach ($g in $prev.gpos) { $prevGpos[$g.id] = $g }
    $curGpos = @{}; foreach ($g in $state.gpos) { if (-not $g.deleted) { $curGpos[$g.id] = $g } }
    $events = Compare-GpoState -PrevGpos $prevGpos -CurGpos $curGpos -PrevSoms $prev.soms -CurSoms $state.soms `
        -PrevWmi $prev.wmi -CurWmi $state.wmi -RunIso $runIso
    $diffs = @{}
    foreach ($k in @($sampleSettings.Keys)) {
        if (-not $prevSettings.ContainsKey($k) -or -not $prevGpos.ContainsKey($k)) { continue }
        $d = Compare-GpoSettings -Old $prevSettings[$k] -New $sampleSettings[$k]
        if ($d.Count) { $diffs[$k] = $d }
    }
    $events = Add-SettingChanges -Events $events -Diffs $diffs -Gpos $curGpos -RunIso $runIso
    foreach ($e in $events) { $e.by = @($by); $activity.Add($e) }
}

Update-GpoLinks
$activity.Add((New-ActivityEntry 'Baseline' ('Initial snapshot: {0} GPOs, {1} linked locations, {2} WMI filters' -f
            $state.gpos.Count, $state.soms.Count, $state.wmi.Count) '2026-11-09T06:00:00Z'))

Invoke-Run '2026-11-12T10:00:00Z' 'CONTOSO\anna.meier' {
    Edit-Gpo edge '2026-11-12T09:41:00Z' -user 2
    Set-SampleSetting edge User $at 'Microsoft Edge/Startup, home page and new tab page > Configure the new tab page URL' 'Enabled; New tab page URL: https://portal.contoso.local'
    Set-SampleSetting edge User $at 'Microsoft Edge > Block third party cookies' 'Enabled'
}
Invoke-Run '2026-11-14T14:00:00Z' 'CONTOSO\admin-jdoe' {
    $new = Copy-Data (G bitlock 'BitLocker - Laptops' 0 9 '2026-11-14T13:12:00Z' '2026-11-14T13:31:00Z' 'UserSettingsDisabled' 'Laptops (battery)' 'XTS-AES 256, TPM + PIN')
    $state.gpos = @($state.gpos) + @($new)
    Set-Links "OU=Laptops,OU=Clients,$dc" '2026-11-14T13:35:00Z' @((L bitlock 1))
    Set-SampleSettings bitlock @(
        (New-S Computer $at 'Windows Components/BitLocker Drive Encryption > Choose drive encryption method and cipher strength (Windows 10 [Version 1511] and later)' 'Enabled; Select the encryption method for operating system drives: XTS-AES 256-bit; Select the encryption method for fixed data drives: XTS-AES 256-bit; Select the encryption method for removable data drives: AES-CBC 256-bit'),
        (New-S Computer $at 'Windows Components/BitLocker Drive Encryption/Operating System Drives > Require additional authentication at startup' 'Enabled; Allow BitLocker without a compatible TPM: Disabled; Configure TPM startup: Do not allow TPM; Configure TPM startup PIN: Require startup PIN with TPM'),
        (New-S Computer $at 'Windows Components/BitLocker Drive Encryption/Operating System Drives > Choose how BitLocker-protected operating system drives can be recovered' 'Enabled; Save BitLocker recovery information to AD DS for operating system drives: Enabled; Do not enable BitLocker until recovery information is stored to AD DS: Enabled')
    )
}
Invoke-Run '2026-11-18T06:00:00Z' 'CONTOSO\luca.rossi' {
    Set-Links "OU=Finance,OU=Users,$dc" '2026-11-17T16:20:00Z' @((L finance 1), (L drives 2 $false))
}
Invoke-Run '2026-11-20T10:00:00Z' 'CONTOSO\admin-jdoe' {
    Edit-Gpo proxy '2026-11-20T08:05:00Z' @{ status = 'AllSettingsDisabled' }
}
Invoke-Run '2026-11-24T14:00:00Z' 'CONTOSO\admin-jdoe' {
    Edit-Gpo win11 '2026-11-24T11:48:00Z' -computer 3
    Set-SampleSetting win11 Computer $sec 'Security options > Interactive logon: Machine inactivity limit' '600 seconds'
    Set-SampleSetting win11 Computer 'Advanced Audit Policy' 'Audit Logon' 'Success and Failure'
    Set-SampleSetting win11 Computer $at 'Windows Components/File Explorer > Configure Windows Defender SmartScreen' 'Enabled; Pick one of the following settings: Warn and prevent bypass'
    Set-SampleSetting win11 Computer 'Advanced Audit Policy' 'Audit Process Creation' 'Success and Failure'
    Set-Links "OU=Clients,$dc" '2026-11-24T11:52:00Z' @((L win11 1 $true $true), (L wufb 2), (L edge 3), (L java 4))
}
Invoke-Run '2026-11-27T10:00:00Z' 'CONTOSO\admin-jdoe' {
    Set-Links "OU=Clients,$dc" '2026-11-27T08:58:00Z' @((L win11 1 $true $true), (L wufb 2), (L edge 3))
    $j = Get-Gpo java; $j.deleted = $true; $j.deletedDetected = '2026-11-27T10:00:00Z'; $j.links = @()
}
Invoke-Run '2026-12-01T10:00:00Z' 'CONTOSO\anna.meier' {
    Set-Links "OU=Clients,$dc" '2026-12-01T09:14:00Z' @((L win11 1 $true $true), (L edge 2), (L wufb 3))
}
Invoke-Run '2026-12-02T14:00:00Z' 'CONTOSO\luca.rossi' {
    Set-Links "OU=Kiosk,OU=Clients,$dc" '2026-12-02T13:02:00Z' @((L kiosk 1)) $true
}
Invoke-Run '2026-12-03T10:00:00Z' 'CONTOSO\admin-jdoe' {
    $g = Get-Gpo finance
    $g.permissions = @($g.permissions) + @([pscustomobject](P 'CONTOSO\GG-Finance-Externals' 'Group' 'GpoApply' $true))
    $g.modified = '2026-12-03T09:27:00Z'
}
Invoke-Run '2026-12-04T14:00:00Z' 'CONTOSO\admin-jdoe' {
    $w = @($state.wmi | Where-Object { $_.name -eq 'Windows 11 clients' })[0]
    $w.queries = @([pscustomobject]@{ namespace = 'root\CIMv2'; query = "SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1 AND BuildNumber >= 22000" })
    $w.changed = '2026-12-04T12:40:00Z'
}
Invoke-Run '2026-12-05T10:00:00Z' 'CONTOSO\luca.rossi' {
    $new = Copy-Data (G firewall 'Test - Firewall Rules' 0 0 '2026-12-05T09:10:00Z' '2026-12-05T09:10:00Z')
    $state.gpos = @($state.gpos) + @($new)
}
Invoke-Run '2026-12-06T14:00:00Z' 'CONTOSO\anna.meier' {
    Edit-Gpo printers '2026-12-06T11:20:00Z' @{ name = 'Printers - Zurich' } -user 2
    Remove-SampleSetting printers '*ZH-1OG-Old'
    Set-SampleSetting printers User 'Preferences: Printers' 'Shared printer: ZH-4OG-Plotter' 'Update; path=\\print01.contoso.local\ZH-4OG-Plotter; targeting: Group CONTOSO\GG-Engineering'
}
Invoke-Run '2026-12-07T06:00:00Z' 'CONTOSO\admin-jdoe' {
    Edit-Gpo web '2026-12-07T05:51:00Z' -computer 1
    Set-SampleSetting web Computer $sec 'Security options > Network security: Restrict NTLM: Incoming NTLM traffic' 'Deny all accounts'
    (Get-Gpo web).computerVersionSysvol -= 1   # SYSVOL not replicated yet on the DC that was read
}

# ---------------------------------------------------------------- report
$current = @{}; foreach ($g in $state.gpos) { if (-not $g.deleted) { $current[$g.id] = $g } }

# Backup versions as Get-GitBackupVersions would find them: one commit per run that changed the GPO itself.
function Get-FakeCommit($text) {
    $md5 = [Security.Cryptography.MD5]::Create()
    return (-join ($md5.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) | Select-Object -First 4 | ForEach-Object { $_.ToString('x2') })).Substring(0, 7)
}
$backupVersions = @{}
$baselineTime = '2026-11-09T06:00:00Z'
foreach ($g in $state.gpos) {
    $runs = @($activity | Where-Object { $_.gpoId -eq $g.id -and $_.type -notlike 'Link*' } | Group-Object { $_.time })
    $list = @($runs | ForEach-Object {
            $first = $_.Group[0]
            $msg = New-CommitMessage -Events @($_.Group) -IsFirstRun $false -GpoCount 0
            [ordered]@{ commit = (Get-FakeCommit "$($g.id)$($_.Name)"); date = $_.Name; subject = $msg.Split("`n")[0] }
        })
    if (@($activity | Where-Object { $_.gpoId -eq $g.id -and $_.type -eq 'GpoCreated' }).Count -eq 0) {
        $list = @([ordered]@{ commit = (Get-FakeCommit "baseline"); date = $baselineTime; subject = "Initial GPO snapshot ($($state.gpos.Count) GPOs)" }) + $list
    }
    $backupVersions[$g.id] = @($list | Sort-Object { $_.date } -Descending)
}
$health = Get-HealthFindings -CurGpos $current -Soms $state.soms -Settings $sampleSettings
$data = [ordered]@{
    generated           = '2026-12-07T06:00:00Z'
    domain              = 'contoso.local'
    dc                  = 'dc01.contoso.local'
    host                = 'DC01'
    version             = $script:ScriptVersion
    dataPath            = 'C:\GpoBackup\data'
    nativeBackup        = $true
    htmlSettingsReports = $false
    auditEnabled        = $true
    warnings            = 0
    git                 = [ordered]@{ enabled = $true; commit = 'a41c9e2'; committed = $true; pushed = $true }
    gpos                = @($state.gpos | Sort-Object { $_.name })
    soms                = $state.soms
    wmiFilters          = $state.wmi
    health              = $health
    settings            = $sampleSettings
    backupVersions      = $backupVersions
    activity            = @($activity | Sort-Object { $_.time } -Descending)
}
New-HtmlReport -TemplatePath (Join-Path $root 'report-template.html') -OutputPath $OutputPath -Data $data

# Banner so nobody mistakes the example for a real report.
$banner = '<div style="background:#2563eb;color:#fff;padding:8px 24px;font:13px/1.4 Segoe UI,system-ui,sans-serif">' +
'Example report with fictional data (contoso.local), built by <code>tests/New-SampleReport.ps1</code>. ' +
'<a style="color:#fff;text-decoration:underline" href="https://github.com/eliasthecactus/gpo-backup">GpoBackup on GitHub</a></div>'
$html = [IO.File]::ReadAllText($OutputPath).Replace('<body>', "<body>`n$banner")
$html = $html.Replace('<title>GPO Backup Report</title>', '<title>GpoBackup: example report</title>')
Write-TextFile -Path $OutputPath -Text $html
Write-Host "Example report written to $OutputPath ($($activity.Count) activity entries, $($health.Count) health findings)"
