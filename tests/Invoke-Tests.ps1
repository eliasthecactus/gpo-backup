<#
.SYNOPSIS
    Tests the parts of GpoBackup.ps1 that need no domain: parsing, change detection,
    health checks, commit messages, report generation and the Git step.
    Runs on Windows PowerShell 5.1 and PowerShell 7 (also on Linux/macOS).
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'GpoBackup.ps1')

$script:Failed = 0
$script:Passed = 0
function Assert-Equal {
    param($Actual, $Expected, [string]$Name)
    if ("$Actual" -ceq "$Expected") { $script:Passed++; Write-Host "  ok    $Name" }
    else { $script:Failed++; Write-Host "  FAIL  $Name`n        expected: $Expected`n        actual:   $Actual" -ForegroundColor Red }
}
function Assert-True { param([bool]$Condition, [string]$Name) Assert-Equal $Condition $true $Name }

Write-Host 'Scripts parse'
foreach ($f in 'GpoBackup.ps1', 'Install-GpoBackupTask.ps1', 'tests/New-SampleReport.ps1', 'tests/Invoke-Tests.ps1') {
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $f), [ref]$null, [ref]$errors)
    Assert-Equal $errors.Count 0 "$f has no syntax errors"
}
$cfg = Import-PowerShellDataFile (Join-Path $root 'config.example.psd1')
Assert-Equal $cfg.Git.Branch 'main' 'config.example.psd1 loads'

Write-Host 'Parsing'
$links = @(ConvertFrom-GpLink '[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000001},cn=policies,cn=system,DC=c,DC=l;0][LDAP://cn={BBBBBBBB-0000-0000-0000-000000000002},cn=policies,cn=system,DC=c,DC=l;3]')
Assert-Equal $links.Count 2 'gPLink: two links'
Assert-Equal $links[0].gpoId 'aaaaaaaa-0000-0000-0000-000000000001' 'gPLink: GUID lower case'
Assert-Equal $links[0].order 2 'gPLink: first entry has the lowest precedence'
Assert-Equal $links[1].order 1 'gPLink: last entry is link order 1'
Assert-Equal $links[1].enabled $false 'gPLink: flag 1 = disabled'
Assert-Equal $links[1].enforced $true 'gPLink: flag 2 = enforced'
Assert-Equal @(ConvertFrom-GpLink ' ').Count 0 'gPLink: blank value has no links'
Assert-Equal (ConvertTo-SomPath 'OU=Laptops,OU=Clients\, Zug,DC=contoso,DC=local') 'contoso.local/Clients, Zug/Laptops' 'DN to path'
$q = @(ConvertFrom-WmiParm2 '2;3;10;45;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType=1;3;10;20;WQL;root\CIMv2;SELECT * FROM Win32_Battery;')
Assert-Equal $q.Count 2 'WMI filter: two queries'
Assert-Equal $q[1].query 'SELECT * FROM Win32_Battery' 'WMI filter: query text'
Assert-Equal (ConvertFrom-GeneralizedTime '20231010123456.000000-000') '2023-10-10T12:34:56Z' 'WMI date'

Write-Host 'Change detection'
function New-TestGpo($id, $name, $uv, $cv, $perms, $status = 'AllSettingsEnabled') {
    [ordered]@{ id = $id; name = $name; status = $status; description = ''; owner = 'CONTOSO\Domain Admins'
        created = '2025-01-01T08:00:00Z'; modified = '2026-12-01T10:00:00Z'
        userVersionAd = $uv; userVersionSysvol = $uv; computerVersionAd = $cv; computerVersionSysvol = $cv
        wmiFilter = $null; permissions = @($perms); links = @(); deleted = $false; deletedDetected = $null
    }
}
function New-TestLink($gid, $order, $enabled = $true, $enforced = $false) { [ordered]@{ gpoId = $gid; order = $order; enabled = $enabled; enforced = $enforced } }
function ConvertTo-Disk($o) { ConvertTo-Json -InputObject $o -Depth 10 | ConvertFrom-Json }   # like reading the previous run from disk

$apply = [ordered]@{ trustee = 'NT AUTHORITY\Authenticated Users'; permission = 'GpoApply'; denied = $false }
$edit = [ordered]@{ trustee = 'CONTOSO\Domain Admins'; permission = 'GpoEditDeleteModifySecurity'; denied = $false }
$a = 'aaaaaaaa-0000-0000-0000-000000000001'; $b = 'bbbbbbbb-0000-0000-0000-000000000002'
$c = 'cccccccc-0000-0000-0000-000000000003'; $d = 'dddddddd-0000-0000-0000-000000000004'
$e = 'eeeeeeee-0000-0000-0000-000000000005'; $missing = 'ffffffff-0000-0000-0000-000000000009'

$prevGpos = @{}
foreach ($g in @((New-TestGpo $a 'Default Domain Policy' 3 12 @($apply, $edit)), (New-TestGpo $b 'Drive mappings' 5 0 @($apply, $edit)),
        (New-TestGpo $c 'Old printers' 1 0 @($apply)), (New-TestGpo $d 'Browser' 0 4 @($apply)))) {
    $prevGpos[$g.id] = ConvertTo-Disk $g
}
$prevSoms = ConvertTo-Disk @(
    [ordered]@{ dn = 'DC=contoso,DC=local'; path = 'contoso.local'; type = 'Domain'; blockInheritance = $false; changed = '2026-11-01T00:00:00Z'; links = @((New-TestLink $a 1)) },
    [ordered]@{ dn = 'OU=Clients,DC=contoso,DC=local'; path = 'contoso.local/Clients'; type = 'OU'; blockInheritance = $false; changed = '2026-11-01T00:00:00Z'; links = @((New-TestLink $b 1), (New-TestLink $c 2), (New-TestLink $d 3)) }
)
$prevWmi = ConvertTo-Disk @([ordered]@{ id = 'w1'; name = 'Win11'; description = ''; queries = @([ordered]@{ namespace = 'root\CIMv2'; query = 'SELECT 1' }) })

$curSoms = @(
    [ordered]@{ dn = 'DC=contoso,DC=local'; path = 'contoso.local'; type = 'Domain'; blockInheritance = $false; changed = '2026-12-06T09:00:00Z'; links = @((New-TestLink $e 1), (New-TestLink $a 2)) },
    [ordered]@{ dn = 'OU=Clients,DC=contoso,DC=local'; path = 'contoso.local/Clients'; type = 'OU'; blockInheritance = $true; changed = '2026-12-06T10:00:00Z'; links = @((New-TestLink $d 1 $true $true), (New-TestLink $b 2 $false)) },
    [ordered]@{ dn = 'OU=Lab,DC=contoso,DC=local'; path = 'contoso.local/Lab'; type = 'OU'; blockInheritance = $false; changed = '2026-12-06T11:00:00Z'; links = @((New-TestLink $missing 1)) }
)
$cur = @{}
$cur[$a] = New-TestGpo $a 'Default Domain Policy' 3 12 @($apply, $edit)
$cur[$a].links = @([ordered]@{ som = 'contoso.local'; order = 2; enabled = $true; enforced = $false })
$cur[$b] = New-TestGpo $b 'Drive mappings' 7 0 @($edit)
$cur[$b].links = @([ordered]@{ som = 'contoso.local/Clients'; order = 2; enabled = $false; enforced = $false })
$cur[$b].modified = '2026-12-06T08:30:00Z'
$cur[$d] = New-TestGpo $d 'Browser settings' 0 4 @($apply) 'UserSettingsDisabled'
$cur[$d].links = @([ordered]@{ som = 'contoso.local/Clients'; order = 1; enabled = $true; enforced = $true })
$cur[$d].computerVersionSysvol = 3
$cur[$e] = New-TestGpo $e 'New baseline' 1 1 @($apply)
$cur[$e].links = @([ordered]@{ som = 'contoso.local'; order = 1; enabled = $true; enforced = $false })
$curWmi = @([ordered]@{ id = 'w1'; name = 'Win11'; description = 'changed'; queries = @([ordered]@{ namespace = 'root\CIMv2'; query = 'SELECT 2' }) },
    [ordered]@{ id = 'w2'; name = 'Servers'; description = ''; queries = @() })

$events = Compare-GpoState -PrevGpos $prevGpos -CurGpos $cur -PrevSoms $prevSoms -CurSoms $curSoms -PrevWmi $prevWmi -CurWmi $curWmi -RunIso '2026-12-07T06:00:00Z'
$types = @($events | ForEach-Object { $_.type })
foreach ($t in 'GpoRenamed', 'StatusChanged', 'SettingsChanged', 'PermissionsChanged', 'GpoCreated', 'GpoDeleted', 'LinkAdded',
    'LinkDisabled', 'LinkEnforced', 'LinkRemoved', 'LinkOrderChanged', 'InheritanceBlocked', 'WmiFilterModified', 'WmiFilterCreated') {
    Assert-True ($types -contains $t) "detects $t"
}
Assert-Equal $events.Count 15 'no extra or duplicate events'
Assert-Equal @($events | Where-Object { $_.type -eq 'LinkOrderChanged' }).Count 1 'link order: one event per location'
Assert-Equal @($events | Where-Object { $_.type -eq 'LinkOrderChanged' -and $_.target -eq 'contoso.local' }).Count 0 'link order: a new link alone is no order change'
Assert-Equal (@($events | Where-Object { $_.type -eq 'SettingsChanged' })[0].detail) 'Settings changed: user settings v5 -> v7' 'settings change shows versions'
Assert-Equal (@($events | Where-Object { $_.type -eq 'GpoDeleted' })[0].gpoName) 'Old printers' 'deleted GPO keeps its name'

$prevGpos[$c].deleted = $true
$same = Compare-GpoState -PrevGpos $prevGpos -CurGpos $cur -PrevSoms (ConvertTo-Disk $curSoms) -CurSoms $curSoms -PrevWmi (ConvertTo-Disk $curWmi) -CurWmi $curWmi -RunIso '2026-12-07T07:00:00Z'
$same = @($same | Where-Object { $_.type -ne 'GpoRenamed' -and $_.type -ne 'StatusChanged' -and $_.type -ne 'SettingsChanged' -and $_.type -ne 'PermissionsChanged' -and $_.type -ne 'GpoCreated' })
Assert-Equal $same.Count 0 'unchanged links / WMI / known deletion give no events'

Write-Host 'Scope (only GPOs linked to some OUs)'
$scopeSoms = @(
    [ordered]@{ dn = 'DC=contoso,DC=local'; path = 'contoso.local'; type = 'Domain'; blockInheritance = $false; changed = $null; links = @((New-TestLink $a 1), (New-TestLink $e 2)) },
    [ordered]@{ dn = 'OU=Clients,DC=contoso,DC=local'; path = 'contoso.local/Clients'; type = 'OU'; blockInheritance = $false; changed = $null; links = @((New-TestLink $b 1)) },
    [ordered]@{ dn = 'OU=Laptops,OU=Clients,DC=contoso,DC=local'; path = 'contoso.local/Clients/Laptops'; type = 'OU'; blockInheritance = $false; changed = $null; links = @((New-TestLink $c 1)) },
    [ordered]@{ dn = 'OU=Clients2,DC=contoso,DC=local'; path = 'contoso.local/Clients2'; type = 'OU'; blockInheritance = $false; changed = $null; links = @((New-TestLink $d 1)) },
    [ordered]@{ dn = 'OU=Servers,DC=contoso,DC=local'; path = 'contoso.local/Servers'; type = 'OU'; blockInheritance = $false; changed = $null; links = @((New-TestLink $b 1), (New-TestLink $e 2)) })
Assert-Equal (ConvertTo-ScopeRules @{}).Count 0 'scope: none configured = no filter'
$rules = ConvertTo-ScopeRules @{ OUs = @('OU=Clients, DC=contoso, DC=local'); IncludeSubOUs = $true }
Assert-Equal $rules[0].value 'OU=Clients,DC=contoso,DC=local' 'scope: DN with spaces normalised'
$sel = Select-ScopedSoms -Soms $scopeSoms -Rules $rules
Assert-Equal (@($sel.ids.Keys | Sort-Object) -join ',') "$b,$c" 'scope: OU and sub-OU, not the sibling OU=Clients2'
Assert-Equal (@($sel.soms | ForEach-Object { $_.path }) -join ',') 'contoso.local/Clients,contoso.local/Clients/Laptops,contoso.local/Servers' 'scope: locations of in-scope GPOs kept'
Assert-Equal (@(@($sel.soms)[2].links | ForEach-Object { $_.gpoId }) -join ',') $b 'scope: other locations only with in-scope GPO links'
$sel = Select-ScopedSoms -Soms $scopeSoms -Rules (ConvertTo-ScopeRules @{ OUs = @('OU=Clients,DC=contoso,DC=local'); IncludeSubOUs = $false })
Assert-Equal (@($sel.ids.Keys) -join ',') $b 'scope: without sub-OUs'
$rules = ConvertTo-ScopeRules @{ OUs = @(@{ Path = 'contoso.local/Clients/'; IncludeSubOUs = $false }, 'contoso.local/Servers', 'OU=Gone,DC=contoso,DC=local'); IncludeSubOUs = $true }
$sel = Select-ScopedSoms -Soms $scopeSoms -Rules $rules
Assert-Equal (@($sel.ids.Keys | Sort-Object) -join ',') "$b,$e" 'scope: report paths and per-OU sub-OU setting'
Assert-Equal (@($sel.unmatched | ForEach-Object { $_.text }) -join ',') 'OU=Gone,DC=contoso,DC=local' 'scope: OU without links is reported'
Assert-Equal (Format-ScopeText $rules) 'contoso.local/Clients (only this OU); contoso.local/Servers (with sub-OUs); OU=Gone,DC=contoso,DC=local (with sub-OUs)' 'scope: text'

$scopeTmp = Join-Path ([IO.Path]::GetTempPath()) ('gpobackup-scope-' + [guid]::NewGuid().ToString('N'))
try {
    $prevDisk = @{}
    foreach ($g in (New-TestGpo $a 'Kept' 1 1 @($apply)), (New-TestGpo $b 'Leaves scope' 1 1 @($apply)), (New-TestGpo $c 'Deleted' 1 1 @($apply))) {
        $prevDisk[$g.id] = ConvertTo-Disk $g
    }
    $curScope = @{ $a = (New-TestGpo $a 'Kept' 1 1 @($apply)) }
    $live = @{ $a = $true; $b = $true }
    $res = Resolve-PreviousGpos -PrevGpos $prevDisk -CurGpos $curScope -LiveIds $live -GposDir $scopeTmp -RunIso '2026-12-08T06:00:00Z'
    Assert-Equal (@($res.events | ForEach-Object { "$($_.type):$($_.gpoName)" }) -join ',') 'GpoOutOfScope:Leaves scope' 'scope: GPO that left the scope is not deleted'
    Assert-Equal (@($res.deleted | ForEach-Object { $_.name }) -join ',') 'Deleted' 'scope: really deleted GPO is still detected'
    Assert-True (-not $res.prev.ContainsKey($b)) 'scope: out-of-scope GPO is not compared'
    $cmp = Compare-GpoState -PrevGpos $res.prev -CurGpos $curScope -PrevSoms @() -CurSoms @() -PrevWmi @() -CurWmi @() -RunIso '2026-12-08T06:00:00Z'
    Assert-Equal (@($cmp | Where-Object { $_.type -eq 'GpoDeleted' } | ForEach-Object { $_.gpoName }) -join ',') 'Deleted' 'deleted GPO is reported in the history'
    Assert-True ((Read-JsonFile (Join-Path $scopeTmp "$b/gpo.json")).outOfScope) 'scope: out-of-scope flag saved'
    $again = Resolve-PreviousGpos -PrevGpos @{ $b = (Read-JsonFile (Join-Path $scopeTmp "$b/gpo.json")) } -CurGpos @{} -LiveIds $live -GposDir $scopeTmp -RunIso '2026-12-09T06:00:00Z'
    Assert-Equal $again.events.Count 0 'scope: out of scope reported only once'
    $back = Resolve-PreviousGpos -PrevGpos @{ $b = (Read-JsonFile (Join-Path $scopeTmp "$b/gpo.json")) } -CurGpos @{ $b = (New-TestGpo $b 'Leaves scope' 1 1 @($apply)) } -LiveIds $live -GposDir $scopeTmp -RunIso '2026-12-10T06:00:00Z'
    Assert-Equal (@($back.events | ForEach-Object { $_.type }) -join ',') 'GpoInScope' 'scope: tracked again when linked again'
}
finally { Remove-Item -LiteralPath $scopeTmp -Recurse -Force -ErrorAction SilentlyContinue }

$old = New-ActivityEntry 'GpoCreated' 'GPO created' '2025-01-01T08:00:00Z' $d 'Older GPO'
$new = New-ActivityEntry 'GpoCreated' 'GPO created' '2026-12-08T05:00:00Z' $e 'New GPO'
$link = New-ActivityEntry 'LinkAdded' 'Linked' '2026-12-08T06:00:00Z' $d 'Older GPO'
$r1 = Resolve-ScopeEvents -Events @($old, $new, $link) -ScopeEvents @() -ScopeChanged $false -ScopeText 'OU=Clients,DC=contoso,DC=local (with sub-OUs)' -LastRun '2026-12-08T02:00:00Z' -RunIso '2026-12-08T06:00:00Z'
Assert-Equal (@($r1 | ForEach-Object { $_.type }) -join ',') 'GpoInScope,GpoCreated,LinkAdded' 'scope: existing GPO newly linked is "now tracked", not "created"'
$r2 = Resolve-ScopeEvents -Events @($link) -ScopeEvents @((New-ActivityEntry 'GpoOutOfScope' 'x' '2026-12-08T06:00:00Z' $b 'B')) -ScopeChanged $true -ScopeText '' -LastRun '2026-12-08T02:00:00Z' -RunIso '2026-12-08T06:00:00Z'
Assert-Equal (@($r2 | ForEach-Object { $_.type }) -join ',') 'ScopeChanged' 'scope change: one summary instead of many events'
Assert-True ($r2[0].detail -like 'Scope changed: all GPOs. 0 GPOs now tracked, 1 no longer tracked*') "scope change: summary text ($($r2[0].detail))"

Write-Host 'Health checks'
$health = Get-HealthFindings -CurGpos $cur -Soms $curSoms
$messages = @($health | ForEach-Object { "$($_.gpoName)|$($_.message)" })
Assert-True (@($messages | Where-Object { $_ -like 'Browser settings|AD and SYSVOL versions differ*' }).Count -eq 1) 'version mismatch'
Assert-True (@($messages | Where-Object { $_ -like 'Drive mappings|Applies to nobody*' }).Count -eq 1) 'no Apply permission'
Assert-True (@($messages | Where-Object { $_ -like 'Drive mappings|All links are disabled' }).Count -eq 1) 'all links disabled'
Assert-True (@($messages | Where-Object { $_ -like '*points to a GPO that does not exist*' }).Count -eq 1) 'link to a missing GPO'

Write-Host 'Commit messages'
Assert-Equal (New-CommitMessage -Events @() -IsFirstRun $true -GpoCount 4) 'Initial GPO snapshot (4 GPOs)' 'first run'
$one = $events[0]; $one.by = @('CONTOSO\jdoe')
Assert-Equal (New-CommitMessage -Events @($one) -IsFirstRun $false -GpoCount 4) "Browser settings: Renamed from 'Browser' to 'Browser settings' (by CONTOSO\jdoe)" 'single change with user'
$subject = (New-CommitMessage -Events $events -IsFirstRun $false -GpoCount 4).Split("`n")[0]
Assert-True ($subject -like 'GPO backup: 15 changes (Browser settings, Drive mappings,*') "summary subject ($subject)"

Write-Host 'Settings parser (fixtures in tests/fixtures)'
$fixtures = Join-Path $PSScriptRoot 'fixtures'
function Read-Fixture($name) { [IO.File]::ReadAllText((Join-Path $fixtures $name)) }
function Find-Setting($list, $side, $nameLike) { @($list | Where-Object { $_.side -eq $side -and $_.name -like $nameLike })[0] }

$edge = ConvertFrom-GpoReportXml (Read-Fixture 'microsoft-edge.xml')
Assert-Equal $edge.Count 9 'Edge: 9 settings (6 computer, 3 user)'
Assert-Equal (Find-Setting $edge 'Computer' '*Configure the home page URL').value 'Enabled; Home page URL: https://intranet.contoso.local' 'ADMX text box'
Assert-Equal (Find-Setting $edge 'Computer' '*Configure the home page URL').area 'Administrative Templates' 'Registry extension shown as Administrative Templates'
Assert-Equal (Find-Setting $edge 'Computer' '*Configure the home page URL').name 'Microsoft Edge/Startup, home page and new tab page > Configure the home page URL' 'category in the name'
Assert-Equal (Find-Setting $edge 'Computer' '*Microsoft Edge startup').value 'Enabled; Action to take on startup: Open a list of URLs' 'ADMX drop-down'
Assert-True ((Find-Setting $edge 'Computer' '*installed silently').value -like '*odfafepnkmbhccpbejgmiehpchacaeak*, gighmmpiobklfepjocnamgkkbiglidom') 'ADMX list box'
Assert-Equal (Find-Setting $edge 'Computer' '*HTTPS warning page').value 'Disabled' 'ADMX disabled policy'
Assert-Equal (Find-Setting $edge 'Computer' 'Extra registry settings*').value '1' 'extra registry setting'
Assert-Equal (Find-Setting $edge 'User' '*new tab page URL').value 'Enabled; New tab page URL: https://intranet.contoso.local/start' 'user side, trailing colon removed'
Assert-Equal (Find-Setting $edge 'User' '*Edge closes').value 'Enabled; Also delete cookies: Disabled' 'ADMX check box'
Assert-Equal @($edge | ForEach-Object { $_.key } | Sort-Object -Unique).Count $edge.Count 'keys are unique'

$ddp = ConvertFrom-GpoReportXml (Read-Fixture 'default-domain-policy.xml')
Assert-Equal (Find-Setting $ddp 'Computer' '*Minimum password length').value '14' 'account policy number'
Assert-Equal (Find-Setting $ddp 'Computer' '*Minimum password length').name 'Password policy > Minimum password length' 'account policy friendly name'
Assert-Equal (Find-Setting $ddp 'Computer' '*complexity requirements').value 'Enabled' 'account policy boolean'
Assert-Equal (Find-Setting $ddp 'Computer' 'Kerberos policy*').value '10' 'Kerberos policy'
Assert-Equal (Find-Setting $ddp 'Computer' 'Event log*').name 'Event log > Security > MaximumLogSize' 'event log setting'

$base = ConvertFrom-GpoReportXml (Read-Fixture 'security-baseline.xml')
Assert-Equal $base.Count 15 'baseline: 15 settings'
Assert-Equal (Find-Setting $base 'Computer' '*LAN Manager authentication level').value 'Send NTLMv2 response only. Refuse LM & NTLM' 'security option text'
Assert-Equal (Find-Setting $base 'Computer' '*inactivity limit').value '900 seconds' 'security option number with unit'
Assert-Equal (Find-Setting $base 'Computer' '*Digitally sign communications (always)').value 'Enabled' 'security option boolean'
Assert-True ((Find-Setting $base 'Computer' '*Remotely accessible registry paths').value -like '*ProductOptions, Software*') 'security option list'
Assert-Equal (Find-Setting $base 'Computer' '*EnableGuestAccount').value '0' 'system access policy'
Assert-Equal (Find-Setting $base 'Computer' '*SeDenyNetworkLogonRight').value 'BUILTIN\Guests, NT AUTHORITY\Local account and member of Administrators group' 'user right members (sorted)'
Assert-Equal (Find-Setting $base 'Computer' '*SeTcbPrivilege').value '(no one)' 'user right without members'
Assert-Equal (Find-Setting $base 'Computer' 'System services*').value 'Disabled' 'service startup mode'
Assert-Equal (Find-Setting $base 'Computer' 'Audit policy*').value 'Success, Failure' 'legacy audit policy'
Assert-Equal (Find-Setting $base 'Computer' 'Restricted groups*').value 'members: CONTOSO\GG-Helpdesk' 'restricted group'
Assert-Equal (Find-Setting $base 'Computer' 'Audit Credential Validation').value 'Success and Failure' 'advanced audit'
Assert-Equal (Find-Setting $base 'Computer' 'Audit Credential Validation').area 'Advanced Audit Policy' 'advanced audit area'
Assert-True ((Find-Setting $base 'Computer' '*Attack Surface Reduction rules').value -like '*56a863a9-875e-4185-98a7-b882c64b5ce5=1*') 'list box with name=value'

$pref = ConvertFrom-GpoReportXml (Read-Fixture 'preferences.xml')
$user = Find-Setting $pref 'Computer' 'Local user: kiosk'
Assert-Equal $user.area 'Preferences: Local Users and Groups' 'preferences area'
Assert-Equal $user.flag 'cpassword' 'stored GPP password is flagged'
Assert-True (-not ($user.value -like '*j1Uyj3Vx8*')) 'cpassword value is never copied into the settings'
Assert-True ((Find-Setting $pref 'Computer' 'Local group:*').value -like '*members: ADD CONTOSO\GG-Kiosk-Admins, REMOVE kiosk*') 'GPP group members'
$drive = Find-Setting $pref 'User' 'Drive: K:'
Assert-Equal $drive.value 'Update; path=\\fs01.contoso.local\kiosk$; label=Kiosk; useLetter=1; letter=K; targeting: Group CONTOSO\GG-Kiosk-Users' 'GPP drive with item-level targeting'
Assert-True ((Find-Setting $pref 'User' 'Shared printer:*').value -like 'Replace; path=\\print01.contoso.local\Kiosk-Printer*item disabled') 'GPP printer, disabled item'
Assert-Equal (Find-Setting $pref 'User' 'Registry:*').name 'Registry: HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoControlPanel' 'GPP registry item inside a collection'
Assert-Equal (Find-Setting $pref 'User' 'Registry:*').value 'Update; type=REG_DWORD; value=00000001' 'GPP registry value'
Assert-Equal (Find-Setting $pref 'User' 'Logon script*').value 'parameters: -Mode Kiosk' 'logon script'
Assert-True ((Find-Setting $pref 'User' 'Folder*').value -like '*DestinationPath: \\fs01.contoso.local\kiosk$\Documents*') 'unknown extension falls back to field list'

Write-Host 'Setting changes'
$edgeXml = Read-Fixture 'microsoft-edge.xml'
$edgeNew = $edgeXml.Replace('<q1:Value>https://intranet.contoso.local</q1:Value>', '<q1:Value>https://portal.contoso.local</q1:Value>')
$edgeNew = [regex]::Replace($edgeNew, '(?s)<q2:Policy>\s*<q2:Name>Enable saving passwords.*?</q2:Policy>', '')
$edgeNew = $edgeNew.Replace('<q1:Name>Allow users to proceed from the HTTPS warning page</q1:Name>', '<q1:Name>Block third party cookies</q1:Name>')
$diff = Compare-GpoSettings -Old $edge -New (ConvertFrom-GpoReportXml $edgeNew)
Assert-Equal $diff.Count 4 'diff: 1 modified, 1 added, 2 removed'
$mod = @($diff | Where-Object { $_.change -eq 'modified' })[0]
Assert-Equal "$($mod.old) => $($mod.new)" 'Enabled; Home page URL: https://intranet.contoso.local => Enabled; Home page URL: https://portal.contoso.local' 'diff: old and new value'
Assert-Equal @($diff | Where-Object { $_.change -eq 'added' })[0].name 'Microsoft Edge > Block third party cookies' 'diff: added setting'
Assert-Equal (Compare-GpoSettings -Old $edge -New $edge).Count 0 'diff: same settings, no changes'
$roundTrip = ConvertTo-Json -InputObject $edge -Depth 5 | ConvertFrom-Json
Assert-Equal (Compare-GpoSettings -Old $roundTrip -New $edge).Count 0 'diff: settings read back from settings.json match'

Write-Host 'Member lists (user rights, restricted groups)'
$secXml = Read-Fixture 'security-baseline.xml'
$sec = ConvertFrom-GpoReportXml $secXml
# Same members, other order (Get-GPOReport does that after a save): no change.
$reordered = $secXml.Replace('<q1:Member>
            <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">NT AUTHORITY\Local account and member of Administrators group</Name>
          </q1:Member>
          <q1:Member>
            <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\Guests</Name>
          </q1:Member>', '<q1:Member>
            <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\Guests</Name>
          </q1:Member>
          <q1:Member>
            <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">NT AUTHORITY\Local account and member of Administrators group</Name>
          </q1:Member>')
Assert-True ($reordered -ne $secXml) 'member order: fixture reordered'
Assert-Equal (Compare-GpoSettings -Old $sec -New (ConvertFrom-GpoReportXml $reordered)).Count 0 'member order: reordered members are no change'
# settings.json written by an older version (unsorted, no list flag) against the new sorted list: no change.
$oldStyle = ConvertTo-Json -InputObject $sec -Depth 5 | ConvertFrom-Json
foreach ($x in $oldStyle) {
    if ($x.name -eq 'User rights > SeDenyNetworkLogonRight') { $x.value = 'NT AUTHORITY\Local account and member of Administrators group, BUILTIN\Guests' }
    $x.PSObject.Properties.Remove('list')
}
Assert-Equal (Compare-GpoSettings -Old $oldStyle -New $sec).Count 0 'member order: older settings.json in another order is no change'
# Real change: one member added, one removed.
$changedXml = $secXml.Replace('<Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\Guests</Name>', '<Name xmlns="http://www.microsoft.com/GroupPolicy/Types">CONTOSO\gmsa-backup$</Name>
          </q1:Member>
          <q1:Member>
            <Name xmlns="http://www.microsoft.com/GroupPolicy/Types">CONTOSO\svc-scan</Name>')
$listDiff = @(Compare-GpoSettings -Old $sec -New (ConvertFrom-GpoReportXml $changedXml))
Assert-Equal $listDiff.Count 1 'member list: one changed setting'
Assert-Equal ((Get-Items $listDiff[0].added) -join ', ') 'CONTOSO\gmsa-backup$, CONTOSO\svc-scan' 'member list: added members'
Assert-Equal ((Get-Items $listDiff[0].removed) -join ', ') 'BUILTIN\Guests' 'member list: removed member'
Assert-Equal (Format-SettingChange $listDiff[0] 200) 'SeDenyNetworkLogonRight: + CONTOSO\gmsa-backup$, + CONTOSO\svc-scan, - BUILTIN\Guests' 'member list: short text'
$listEvent = New-ActivityEntry 'SettingsChanged' 'Settings changed: computer settings v4 -> v5' '2026-12-08T06:00:00Z' $a 'Server baseline'
$listEvent.changes = $listDiff
Assert-True ((New-CommitMessage -Events @($listEvent) -IsFirstRun $false -GpoCount 1).Contains('User rights > SeDenyNetworkLogonRight: + CONTOSO\gmsa-backup$, + CONTOSO\svc-scan, - BUILTIN\Guests')) 'member list: commit message shows only the difference'
$listMail = (New-MailContent -Events @($listEvent) -DomainDns 'contoso.local' -RunIso '2026-12-08T06:00:00Z' -ComputerName 'MGMT01').html
Assert-True ($listMail.Contains('+ CONTOSO\gmsa-backup$') -and $listMail.Contains('&minus; BUILTIN\Guests') -and -not $listMail.Contains('&rarr;')) 'member list: mail shows only the difference'
Assert-Equal ((Get-ListItems 'members: B, a; member of: C') -join '|') 'members: B|members: a|member of: C' 'restricted groups: members and member-of compared separately'

$evs = @((New-ActivityEntry 'SettingsChanged' 'Settings changed: computer settings v6 -> v7' '2026-12-01T10:00:00Z' 'e9f' 'Microsoft Edge Settings'))
$attached = Add-SettingChanges -Events $evs -Diffs @{ 'e9f' = @($mod); 'abc' = $diff } -Gpos @{ 'abc' = [ordered]@{ name = 'Other'; modified = '2026-12-02T10:00:00Z' } } -RunIso '2026-12-07T06:00:00Z'
Assert-Equal $attached.Count 2 'changes: event created when the version did not move'
Assert-Equal $attached[0].detail "Settings changed: computer settings v6 -> v7. Configure the home page URL: 'Enabled; Home page URL: https://intranet.contoso.local' -> 'Enabled; Home page URL: https://portal.contoso.local'" 'changes: detail names the setting'
Assert-Equal $attached[1].detail 'Settings changed. 4 settings (1 added, 1 modified, 2 removed)' 'changes: summary for many changes'
$msg = New-CommitMessage -Events @($attached[0]) -IsFirstRun $false -GpoCount 1
Assert-Equal $msg.Split("`n")[0] 'Microsoft Edge Settings: Settings changed: computer settings v6 -> v7, 1 setting' 'commit: short subject with the number of settings'
Assert-True ($msg.Contains("`n`n~ [Computer] Administrative Templates > Microsoft Edge/Startup, home page and new tab page > Configure the home page URL: Enabled; Home page URL: https://intranet.contoso.local -> Enabled; Home page URL: https://portal.contoso.local")) 'commit: body lists the setting with old and new value'
$multi = New-CommitMessage -Events $attached -IsFirstRun $false -GpoCount 2
Assert-True ($multi.Contains("- Other: Settings changed, 4 settings`n    ~ [Computer] ") -and $multi.Contains("`n    + [Computer] Administrative Templates > Microsoft Edge > Block third party cookies = Disabled")) 'commit: settings indented under their GPO'

$prefGpo = [ordered]@{ id = 'kiosk'; name = 'Kiosk'; status = 'AllSettingsEnabled'; userVersionAd = 1; userVersionSysvol = 1; computerVersionAd = 1; computerVersionSysvol = 1; permissions = @($apply); links = @([ordered]@{ enabled = $true }) }
$h2 = Get-HealthFindings -CurGpos @{ kiosk = $prefGpo } -Soms @() -Settings @{ kiosk = $pref }
Assert-True (@($h2 | Where-Object { $_.message -like '*cpassword*MS14-025*' }).Count -eq 1) 'health: stored GPP password'

Write-Host 'Report and README'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('gpobackup-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $data = [ordered]@{ generated = '2026-12-07T06:00:00Z'; domain = 'contoso.local'; dc = 'dc01'; gpos = @($cur.Values); soms = $curSoms
        wmiFilters = $curWmi; health = $health; activity = $events; git = [ordered]@{ enabled = $false }
    }
    $data.gpos[0].description = 'contains </script> on purpose'
    $html = Join-Path $tmp 'index.html'
    New-HtmlReport -TemplatePath (Join-Path $root 'report-template.html') -OutputPath $html -Data $data
    $content = [IO.File]::ReadAllText($html)
    Assert-True (-not $content.Contains('__GPO_DATA__')) 'report: data inserted'
    Assert-Equal ([regex]::Matches($content, '</script>').Count) 2 'report: data cannot close the script tag'
    $readme = New-RepoReadme -Gpos @($cur.Values) -Activity $events -DomainDns 'contoso.local' -RunIso '2026-12-07T06:00:00Z'
    Assert-True ($readme.Contains('| [Drive mappings](gpos/bbbbbbbb-0000-0000-0000-000000000002/gpo.json)')) 'repo README lists GPOs'

    Write-Host 'Mail'
    Assert-Equal (Format-EventType 'SettingsChanged') 'Settings changed' 'mail: event type label'
    Assert-Equal (Format-EventType 'GpoCreated') 'GPO created' 'mail: GPO label'
    Assert-Equal (Format-EventType 'WmiFilterDeleted') 'WMI filter deleted' 'mail: WMI label'
    $mailEvent = New-ActivityEntry 'SettingsChanged' 'Settings changed: computer settings v4 -> v6. 2 settings' '2026-12-07T06:00:00Z' $a 'Edge <Baseline>'
    $mailEvent.changes = @(
        [ordered]@{ change = 'modified'; side = 'Computer'; area = 'Administrative Templates'; name = 'Allow <script> & co'; old = 'Disabled'; new = 'Enabled' },
        [ordered]@{ change = 'added'; side = 'User'; area = 'Preferences'; name = 'Drive H:'; old = $null; new = '\\fs01\home' })
    $mailEvent.by = @('CONTOSO\jdoe')
    $mail = New-MailContent -Events @($mailEvent) -DomainDns 'contoso.local' -RunIso '2026-12-07T06:00:00Z' -ComputerName 'MGMT01' -ReportUrl 'file://fs01/it$/gpo/index.html' -SubjectPrefix '[GPO]'
    Assert-Equal $mail.subject '[GPO] Edge <Baseline>: Settings changed: computer settings v4 -> v6, 2 settings (by CONTOSO\jdoe)' 'mail: subject from the change'
    Assert-True ($mail.html.Contains('Allow &lt;script&gt; &amp; co') -and -not $mail.html.Contains('<script>')) 'mail: setting names are escaped'
    Assert-True ($mail.html.Contains('Edge &lt;Baseline&gt;')) 'mail: GPO name is escaped'
    Assert-True ($mail.html.Contains('by CONTOSO\jdoe')) 'mail: shows who'
    Assert-True ($mail.html.Contains('href="file://fs01/it$/gpo/index.html"')) 'mail: report link'
    Assert-True ($mail.html.Contains('Settings changed: computer settings v4 -&gt; v6</div>')) 'mail: detail cut before the setting list'
    $many = @(1..3 | ForEach-Object { New-ActivityEntry 'LinkAdded' 'Linked' '2026-12-07T06:00:00Z' $b "GPO $_" })
    Assert-Equal (New-MailContent -Events $many -DomainDns 'contoso.local' -RunIso '2026-12-07T06:00:00Z' -ComputerName 'MGMT01' -SubjectPrefix '[GPO]').subject '[GPO] 3 changes (GPO 1, GPO 2, GPO 3)' 'mail: summary subject'

    $pickup = Join-Path $tmp 'mail'
    New-Item -ItemType Directory -Path $pickup | Out-Null
    $mailCfg = @{ Enabled = $true; PickupDirectory = $pickup; From = 'GPO Backup <gpo-backup@contoso.local>'; To = @('a@contoso.local', 'b@contoso.local') }
    Send-GpoMail -MailCfg $mailCfg -Subject $mail.subject -Html $mail.html
    $eml = @(Get-ChildItem -LiteralPath $pickup -Filter *.eml)
    Assert-Equal $eml.Count 1 'mail: message written'
    $raw = [IO.File]::ReadAllText($eml[0].FullName)
    Assert-True ($raw -match '(?m)^To: a@contoso\.local, b@contoso\.local') 'mail: two recipients'
    Assert-True ($raw -match '(?m)^Content-Type: text/html') 'mail: HTML body'
    Send-FailureMail -MailCfg $mailCfg -ErrorText 'LDAP server unavailable'
    Assert-Equal @(Get-ChildItem -LiteralPath $pickup -Filter *.eml).Count 2 'mail: failure mail written'
    $mailCfg.OnFailure = $false
    Send-FailureMail -MailCfg $mailCfg -ErrorText 'x'
    Assert-Equal @(Get-ChildItem -LiteralPath $pickup -Filter *.eml).Count 2 'mail: OnFailure = $false sends nothing'
    $noTo = $false
    try { Send-GpoMail -MailCfg @{ PickupDirectory = $pickup; From = 'a@contoso.local'; To = @() } -Subject 's' -Html 'h' } catch { $noTo = $_.Exception.Message -like '*To is empty*' }
    Assert-True $noTo 'mail: missing recipients are an error'

    Write-Host 'Native backup swap'
    $script:FakeBackupFails = $false
    $script:FakeBackupContent = 'v1'
    function Backup-GPO {
        # Stand-in for the GroupPolicy cmdlet: writes a {BackupId} folder like the real one.
        param($Guid, $Path, $Comment, $Domain, $Server)
        if ($script:FakeBackupFails) { throw 'The system cannot find the path specified (SYSVOL)' }
        $dir = Join-Path $Path ('{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}')
        New-Item -ItemType Directory -Path $dir | Out-Null
        Write-TextFile (Join-Path $dir 'gpreport.xml') $script:FakeBackupContent
    }
    function Read-FakeBackup($gpoDir) { [IO.File]::ReadAllText((Get-ChildItem -LiteralPath (Join-Path $gpoDir 'backup') -Recurse -Filter gpreport.xml)[0].FullName) }
    $gpoDir = Join-Path $tmp 'swap\gpos\aaaa'
    New-Item -ItemType Directory -Path $gpoDir | Out-Null
    [void](Update-GpoBackup -Guid $a -GpoDir $gpoDir -Comment 't')
    Assert-Equal (Read-FakeBackup $gpoDir) 'v1' 'backup: first backup written'
    $script:FakeBackupContent = 'v2'
    [void](Update-GpoBackup -Guid $a -GpoDir $gpoDir -Comment 't')
    Assert-Equal (Read-FakeBackup $gpoDir) 'v2' 'backup: replaced after a successful backup'
    Assert-Equal @(Get-ChildItem -LiteralPath (Join-Path $gpoDir 'backup') -Directory).Count 1 'backup: only the newest backup in the folder'
    $script:FakeBackupFails = $true
    $swapFailed = $false
    try { [void](Update-GpoBackup -Guid $a -GpoDir $gpoDir -Comment 't') } catch { $swapFailed = $true }
    Assert-True $swapFailed 'backup: failure is reported'
    Assert-Equal (Read-FakeBackup $gpoDir) 'v2' 'backup: failed backup keeps the previous one'
    Assert-Equal @(Get-ChildItem -LiteralPath $gpoDir -Directory | ForEach-Object { $_.Name }) -join ',' 'backup' 'backup: no temporary folders left'
    Rename-Item -LiteralPath (Join-Path $gpoDir 'backup') -NewName 'backup.old'   # as if a run stopped between the two renames
    $script:FakeBackupFails = $false; $script:FakeBackupContent = 'v3'
    [void](Update-GpoBackup -Guid $a -GpoDir $gpoDir -Comment 't')
    Assert-Equal (Read-FakeBackup $gpoDir) 'v3' 'backup: recovers from an interrupted run'
    Remove-Item Function:\Backup-GPO

    $git = Get-Command git -ErrorAction SilentlyContinue
    if ($git) {
        Write-Host 'Git'
        $remote = Join-Path $tmp 'remote.git'
        & $git.Source init -q --bare $remote
        $script:DataPath = Join-Path $tmp 'data'
        New-Item -ItemType Directory -Path $script:DataPath | Out-Null
        Write-TextFile (Join-Path $script:DataPath 'links.json') '{"a":1}'
        $gitCfg = @{ Enabled = $true; Remote = $remote; Branch = 'main'; GitExe = $git.Source }
        $s1 = Publish-GitRepository -GitCfg $gitCfg -Message 'Initial GPO snapshot (1 GPOs)' -WorkPath $tmp
        $s2 = Publish-GitRepository -GitCfg $gitCfg -Message 'nothing' -WorkPath $tmp
        Write-TextFile (Join-Path $script:DataPath 'links.json') '{"a":2}'
        $s3 = Publish-GitRepository -GitCfg $gitCfg -Message 'Drive mappings: Link disabled' -WorkPath $tmp
        Assert-True ($s1.committed -and $s1.pushed) 'git: first commit pushed'
        Assert-True ((-not $s2.committed) -and $s2.commit -eq $s1.commit) 'git: no commit without changes'
        Assert-True ($s3.committed -and $s3.pushed -and $s3.commit -ne $s1.commit) 'git: change committed and pushed'
        $log = & $git.Source --git-dir=$remote log --format=%s main
        Assert-Equal ($log -join ' / ') 'Drive mappings: Link disabled / Initial GPO snapshot (1 GPOs)' 'git: remote history'
        Assert-True (-not (Test-Path (Join-Path $tmp 'commit-message.txt'))) 'git: temporary message file removed'

        Write-Host 'Git, local only (no remote)'
        $script:DataPath = Join-Path $tmp 'local\data'
        $localCfg = @{ Enabled = $true; Remote = ''; Branch = 'main'; GitExe = $git.Source }
        $bk = Join-Path $script:DataPath "gpos/$a/backup/{11111111-0000-0000-0000-000000000001}"
        Write-TextFile (Join-Path $bk 'gpreport.xml') 'version 1'
        $l1 = Publish-GitRepository -GitCfg $localCfg -Message 'Initial GPO snapshot (1 GPOs)' -WorkPath $tmp
        Write-TextFile (Join-Path $script:DataPath 'links.json') '{"only":"links"}'
        $l2 = Publish-GitRepository -GitCfg $localCfg -Message 'Links changed' -WorkPath $tmp
        Remove-Item -LiteralPath (Split-Path -Parent $bk) -Recurse -Force
        $bk2 = Join-Path $script:DataPath "gpos/$a/backup/{11111111-0000-0000-0000-000000000002}"
        Write-TextFile (Join-Path $bk2 'gpreport.xml') 'version 2 (broken)'
        $l3 = Publish-GitRepository -GitCfg $localCfg -Message 'Edge: Settings changed' -WorkPath $tmp
        Assert-True ($l1.committed -and $l3.committed -and $null -eq $l1.pushed) 'local git: commits without a remote, no push'
        # Data folder created by another account (manual run as admin, task as SYSTEM): Git must still work.
        # Windows: really hand the folder to SYSTEM, like a task running as SYSTEM after a manual run. Elsewhere: Git's test switch.
        $onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
        if ($onWindows) {
            & icacls.exe $script:DataPath /setowner 'NT AUTHORITY\SYSTEM' /T /C /Q 2>&1 | Out-Null
            Write-Host "        data folder owner: $((Get-Acl -LiteralPath $script:DataPath).Owner)"
        }
        $env:GIT_TEST_ASSUME_DIFFERENT_OWNER = '1'
        $env:GIT_CONFIG_NOSYSTEM = '1'   # CI images trust every folder in the system config (safe.directory=*)
        try {
            $previousEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            $plain = (& $git.Source -C $script:DataPath config core.autocrlf false 2>&1 | ForEach-Object { "$_" }) -join ' '
            $foreign = $LASTEXITCODE
            $ErrorActionPreference = $previousEap
            Write-TextFile (Join-Path $script:DataPath 'owner.txt') 'x'
            $l4 = Publish-GitRepository -GitCfg $localCfg -Message 'Owner test' -WorkPath $tmp
        }
        finally { Remove-Item Env:\GIT_TEST_ASSUME_DIFFERENT_OWNER, Env:\GIT_CONFIG_NOSYSTEM }
        if ($foreign -ne 0) { Assert-True $l4.committed "local git: works in a folder owned by another account (plain git: $plain)" }
        else { Write-Host "  skip  this git does not simulate another owner ($plain)" }
        Assert-Equal (Invoke-Git remote).Output '' 'local git: no remote configured'
        $versions = Get-GitBackupVersions
        Assert-Equal $versions[$a].Count 2 'local git: two backup versions (links-only commit not counted)'
        Assert-Equal $versions[$a][0].commit $l3.commit 'local git: newest version first'
        Assert-Equal $versions[$a][1].commit $l1.commit 'local git: older version is the first commit'
        Assert-Equal $versions[$a][1].subject 'Initial GPO snapshot (1 GPOs)' 'local git: version subject'
        # The commands the report shows for an older version
        $zip = Join-Path $tmp "gpo-$($l1.commit)"
        & $git.Source -C $script:DataPath archive --format=zip -o "$zip.zip" $l1.commit "gpos/$a/backup"
        Expand-Archive "$zip.zip" $zip -Force
        $restored = Get-ChildItem -LiteralPath (Join-Path $zip "gpos/$a/backup") -Recurse -Filter gpreport.xml
        Assert-Equal ([IO.File]::ReadAllText($restored[0].FullName)) 'version 1' 'local git: older backup can be extracted'
        Assert-Equal (& $git.Source -C $script:DataPath status --porcelain) $null 'local git: extracting leaves the repository untouched'
    }
    else { Write-Host '  skip  git not installed' }
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host "$script:Passed passed, $script:Failed failed"
if ($script:Failed -gt 0) { exit 1 }
