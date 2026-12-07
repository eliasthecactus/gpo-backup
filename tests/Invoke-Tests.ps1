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
foreach ($f in 'GpoBackup.ps1', 'Install-GpoBackupTask.ps1', 'tests/New-SampleReport.ps1') {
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
    }
    else { Write-Host '  skip  git not installed' }
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host "$script:Passed passed, $script:Failed failed"
if ($script:Failed -gt 0) { exit 1 }
