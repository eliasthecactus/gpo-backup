<#
.SYNOPSIS
    Backs up all Group Policy Objects, tracks their changes and builds an HTML report.

.DESCRIPTION
    Meant to run as a scheduled task on a domain controller (or on a management server
    with the GPMC / RSAT Group Policy tools). Every run:

      1. reads every GPO (status, versions, owner, WMI filter, permissions),
         all GPO links (domain, OUs, sites) and all WMI filters,
      2. compares that with the data of the previous run and records every change
         (created, deleted, renamed, settings changed, link added/removed/enabled/
         disabled/enforced, link order, blocked inheritance, permissions ...)
         in activity.json,
      3. writes a settings report (report.xml) and a native Backup-GPO backup for
         every GPO that changed,
      4. optionally looks up who made the changes (Security event 5136 on the DCs),
      5. optionally commits and pushes the data folder to a Git remote (e.g. Gitea),
      6. builds report\index.html.

    All settings live in config.psd1 next to this script.

.PARAMETER ConfigPath
    Path to the configuration file. Default: config.psd1 next to the script.

.EXAMPLE
    .\GpoBackup.ps1
    .\GpoBackup.ps1 -ConfigPath D:\GpoBackup\config.psd1
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.psd1')
)

$ErrorActionPreference = 'Stop'
$script:ScriptVersion = '1.0.0'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding $false
$script:LogFile = $null
$script:WarningCount = 0

#region Helpers ---------------------------------------------------------------

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($Level -eq 'WARN') { $script:WarningCount++ }
    Write-Host $line
    if ($script:LogFile) {
        [IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, $script:Utf8NoBom)
    }
}

function Get-Setting {
    param($Table, [string]$Name, $Default)
    if ($null -ne $Table -and $Table.ContainsKey($Name)) {
        $value = $Table[$Name]
        if ($null -ne $value -and "$value" -ne '') { return $value }
    }
    return $Default
}

function ConvertTo-IsoDate {
    param($Value, [switch]$AssumeUtc)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $d = [datetime]$Value
    if ($d.Kind -eq [DateTimeKind]::Unspecified -and $AssumeUtc) {
        $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc)
    }
    return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function ConvertFrom-GeneralizedTime {
    # msWMI-* dates look like 20231010123456.000000-000
    param([string]$Value)
    if ($Value -match '^(\d{14})') {
        $d = [datetime]::ParseExact($Matches[1], 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture)
        return [datetime]::SpecifyKind($d, [DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    return $null
}

function Write-TextFile {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Text, $script:Utf8NoBom)
}

function Write-JsonFile {
    param([string]$Path, $Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 12
    Write-TextFile -Path $Path -Text (($json -replace "`r`n", "`n") + "`n")
}

function Read-JsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $raw = [IO.File]::ReadAllText($Path, $script:Utf8NoBom)
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return ($raw | ConvertFrom-Json)
}

function Read-JsonArray {
    # Always returns an array (empty when the file is missing), never $null.
    param([string]$Path)
    $value = Read-JsonFile -Path $Path
    if ($null -eq $value) { return , @() }
    return , @($value | Where-Object { $null -ne $_ })
}

function Get-Items {
    # Turns $null / scalar / array (from JSON or live data) into a clean array.
    param($Value)
    if ($null -eq $Value) { return , @() }
    return , @($Value | Where-Object { $null -ne $_ })
}

function ConvertTo-SomPath {
    # CN=...,OU=Laptops,OU=Clients,DC=contoso,DC=local -> contoso.local/Clients/Laptops
    param([string]$Dn)
    $dc = @()
    $parts = @()
    foreach ($rdn in ($Dn -split '(?<!\\),')) {
        if ($rdn -match '^DC=(.+)$') { $dc += $Matches[1] }
        else { $parts += (($rdn -replace '^[A-Za-z]+=', '') -replace '\\(.)', '$1') }
    }
    [array]::Reverse($parts)
    return ((@($dc -join '.') + $parts) -join '/')
}

function ConvertFrom-GpLink {
    # gPLink: [LDAP://cn={GUID},cn=policies,...;0][LDAP://...;2]
    # Flags: 1 = link disabled, 2 = enforced. The last entry has link order 1.
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $found = [regex]::Matches($Value, '\[LDAP://(?<dn>[^;\]]+);(?<flags>\d+)\]',
        [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $n = $found.Count
    for ($i = 0; $i -lt $n; $i++) {
        $m = $found[$i]
        $flags = [int]$m.Groups['flags'].Value
        $guid = $null
        $gm = [regex]::Match($m.Groups['dn'].Value, '\{([0-9a-fA-F\-]{36})\}')
        if ($gm.Success) { $guid = $gm.Groups[1].Value.ToLowerInvariant() }
        [ordered]@{
            gpoId    = $guid
            order    = $n - $i
            enabled  = (($flags -band 1) -eq 0)
            enforced = (($flags -band 2) -eq 2)
        }
    }
}

function ConvertFrom-WmiParm2 {
    # msWMI-Parm2: 1;3;10;66;WQL;root\CIMv2;SELECT ... ;3;10;...
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $found = [regex]::Matches($Value, ';WQL;(?<ns>[^;]*);(?<q>.*?);(?=\d+;\d+;\d+;WQL;|$)')
    foreach ($m in $found) {
        [ordered]@{ namespace = $m.Groups['ns'].Value; query = $m.Groups['q'].Value }
    }
}

function ConvertTo-PermissionKey {
    param($Permission)
    $key = '{0}: {1}' -f $Permission.trustee, $Permission.permission
    if ($Permission.denied) { $key += ' (deny)' }
    return $key
}

function Get-LdapPath {
    param([string]$Dn)
    $prefix = $script:LdapPrefix
    if ($prefix) { return "LDAP://$prefix/$Dn" }
    return "LDAP://$Dn"
}

function Search-Ldap {
    param(
        [string]$SearchBase,
        [string]$Filter,
        [string[]]$Properties,
        [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree'
    )
    $entry = New-Object System.DirectoryServices.DirectoryEntry (Get-LdapPath $SearchBase)
    $searcher = New-Object System.DirectoryServices.DirectorySearcher $entry, $Filter
    $searcher.PageSize = 1000
    $searcher.SearchScope = [System.DirectoryServices.SearchScope]::$Scope
    foreach ($p in $Properties) { [void]$searcher.PropertiesToLoad.Add($p) }
    $results = $searcher.FindAll()
    try {
        foreach ($r in $results) {
            $o = @{}
            foreach ($p in $Properties) {
                $values = $r.Properties[$p.ToLowerInvariant()]
                if ($null -eq $values -or $values.Count -eq 0) { $o[$p] = $null }
                elseif ($values.Count -eq 1) { $o[$p] = $values[0] }
                else { $o[$p] = @($values) }
            }
            $o
        }
    }
    finally {
        $results.Dispose()
        $searcher.Dispose()
        $entry.Dispose()
    }
}

#endregion

#region Collection ------------------------------------------------------------

function Get-SomInventory {
    # Every place a GPO can be linked: domain root, OUs, sites.
    param([string]$DefaultNC, [string]$ConfigNC)
    $props = 'distinguishedName', 'name', 'gPLink', 'gPOptions', 'whenChanged'
    $raw = @()
    $raw += @(Search-Ldap -SearchBase $DefaultNC -Filter '(objectClass=*)' -Properties $props -Scope Base |
        ForEach-Object { $_['type'] = 'Domain'; $_ })
    $raw += @(Search-Ldap -SearchBase $DefaultNC -Properties $props -Scope Subtree `
            -Filter '(&(objectClass=organizationalUnit)(|(gPLink=*)(gPOptions=*)))' |
        ForEach-Object { $_['type'] = 'OU'; $_ })
    try {
        $raw += @(Search-Ldap -SearchBase "CN=Sites,$ConfigNC" -Properties $props -Scope OneLevel `
                -Filter '(&(objectClass=site)(gPLink=*))' |
            ForEach-Object { $_['type'] = 'Site'; $_ })
    }
    catch { Write-Log "Could not read site links: $($_.Exception.Message)" 'WARN' }

    $soms = foreach ($s in $raw) {
        $dn = [string]$s['distinguishedName']
        $links = @(ConvertFrom-GpLink -Value ([string]$s['gPLink']) | Sort-Object { $_.order })
        $block = (([int]("0" + $s['gPOptions'])) -band 1) -eq 1
        if ($links.Count -eq 0 -and -not $block) { continue }
        $path = if ($s['type'] -eq 'Site') { 'Site: ' + $s['name'] } else { ConvertTo-SomPath $dn }
        [ordered]@{
            dn               = $dn
            path             = $path
            type             = $s['type']
            blockInheritance = $block
            changed          = (ConvertTo-IsoDate $s['whenChanged'] -AssumeUtc)
            links            = $links
        }
    }
    return , @($soms | Sort-Object { $_.path })
}

function Get-WmiFilterInventory {
    param([string]$DefaultNC)
    try {
        $raw = @(Search-Ldap -SearchBase "CN=SOM,CN=WMIPolicy,CN=System,$DefaultNC" -Scope OneLevel `
                -Filter '(objectClass=msWMI-Som)' `
                -Properties 'msWMI-ID', 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2', 'msWMI-Author', 'msWMI-CreationDate', 'msWMI-ChangeDate')
    }
    catch {
        Write-Log "Could not read WMI filters: $($_.Exception.Message)" 'WARN'
        return , @()
    }
    $filters = foreach ($w in $raw) {
        [ordered]@{
            id          = ([string]$w['msWMI-ID']).Trim('{', '}').ToLowerInvariant()
            name        = [string]$w['msWMI-Name']
            description = [string]$w['msWMI-Parm1']
            queries     = @(ConvertFrom-WmiParm2 -Value ([string]$w['msWMI-Parm2']))
            author      = [string]$w['msWMI-Author']
            created     = (ConvertFrom-GeneralizedTime ([string]$w['msWMI-CreationDate']))
            changed     = (ConvertFrom-GeneralizedTime ([string]$w['msWMI-ChangeDate']))
        }
    }
    return , @($filters | Sort-Object { $_.name })
}

function Get-GpoAuditEvents {
    # Who changed GPOs / links: Security events 5136 (modified), 5137 (created), 5141 (deleted).
    # Needs "Audit Directory Service Changes" on the DCs.
    param([datetime]$Since, [string[]]$DomainControllers, [string]$DefaultNC)

    if (-not $DomainControllers -or $DomainControllers.Count -eq 0) {
        $DomainControllers = @(Search-Ldap -SearchBase $DefaultNC -Properties 'dNSHostName' `
                -Filter '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' |
            ForEach-Object { [string]$_['dNSHostName'] } | Where-Object { $_ })
    }
    $localNames = @($env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $opNames = @{ '%%14674' = 'value added'; '%%14675' = 'value deleted' }
    $result = New-Object System.Collections.Generic.List[object]

    foreach ($dc in $DomainControllers) {
        $query = @{ LogName = 'Security'; Id = 5136, 5137, 5141; StartTime = $Since }
        try {
            if ($localNames -contains $dc -or $dc -like "$env:COMPUTERNAME.*") {
                $events = @(Get-WinEvent -FilterHashtable $query -ErrorAction Stop)
            }
            else {
                $events = @(Get-WinEvent -ComputerName $dc -FilterHashtable $query -ErrorAction Stop)
            }
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { continue }
            Write-Log "Could not read the Security log on ${dc}: $($_.Exception.Message)" 'WARN'
            continue
        }
        foreach ($e in $events) {
            $x = [xml]$e.ToXml()
            $d = @{}
            foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            $cls = $d['ObjectClass']
            $attr = $d['AttributeLDAPDisplayName']
            $relevant = ($cls -eq 'groupPolicyContainer') -or
            (($cls -eq 'organizationalUnit' -or $cls -eq 'domainDNS' -or $cls -eq 'site') -and
                ($attr -eq 'gPLink' -or $attr -eq 'gPOptions'))
            if (-not $relevant) { continue }
            $op = switch ($e.Id) { 5137 { 'created' } 5141 { 'deleted' } default { $opNames[$d['OperationType']] } }
            $result.Add([ordered]@{
                    time      = (ConvertTo-IsoDate $e.TimeCreated)
                    dc        = $dc
                    user      = ('{0}\{1}' -f $d['SubjectDomainName'], $d['SubjectUserName'])
                    objectDn  = $d['ObjectDN']
                    attribute = $attr
                    operation = $op
                })
        }
    }
    return , $result.ToArray()
}

#endregion

#region Comparison and health -------------------------------------------------

function New-ActivityEntry {
    param(
        [string]$Type, [string]$Detail, [string]$Time,
        [string]$GpoId = $null, [string]$GpoName = $null,
        [string]$Target = $null, [string]$TargetDn = $null
    )
    [ordered]@{
        time     = $Time
        type     = $Type
        gpoId    = $GpoId
        gpoName  = $GpoName
        target   = $Target
        targetDn = $TargetDn
        detail   = $Detail
        by       = @()
    }
}

function Compare-GpoState {
    <#
        Compares the previous run with the current one and returns activity entries.
        PrevGpos / CurGpos: hashtable id -> record (deleted GPOs included in PrevGpos)
        PrevSoms / CurSoms: arrays of SOM records with links
        PrevWmi / CurWmi : arrays of WMI filter records
    #>
    param(
        [hashtable]$PrevGpos, [hashtable]$CurGpos,
        $PrevSoms, $CurSoms,
        $PrevWmi, $CurWmi,
        [string]$RunIso
    )
    $events = New-Object System.Collections.Generic.List[object]

    $nameOf = {
        param($id)
        if ($CurGpos.ContainsKey($id)) { return $CurGpos[$id].name }
        if ($PrevGpos.ContainsKey($id)) { return $PrevGpos[$id].name }
        return "{$id}"
    }

    # --- GPO objects
    foreach ($c in @($CurGpos.Values | Sort-Object { $_.name })) {
        $id = $c.id
        $p = $null
        if ($PrevGpos.ContainsKey($id)) { $p = $PrevGpos[$id] }
        if ($null -eq $p) {
            $events.Add((New-ActivityEntry 'GpoCreated' 'GPO created' $c.created $id $c.name))
            continue
        }
        if ($p.deleted) {
            $events.Add((New-ActivityEntry 'GpoRestored' 'GPO exists again (restored or recreated with the same GUID)' $RunIso $id $c.name))
        }
        if ($p.name -ne $c.name) {
            $events.Add((New-ActivityEntry 'GpoRenamed' ("Renamed from '{0}' to '{1}'" -f $p.name, $c.name) $c.modified $id $c.name))
        }
        if ($p.status -ne $c.status) {
            $events.Add((New-ActivityEntry 'StatusChanged' ('Status: {0} -> {1}' -f $p.status, $c.status) $c.modified $id $c.name))
        }
        $parts = @()
        if ([int]$p.userVersionAd -ne [int]$c.userVersionAd) {
            $parts += ('user settings v{0} -> v{1}' -f $p.userVersionAd, $c.userVersionAd)
        }
        if ([int]$p.computerVersionAd -ne [int]$c.computerVersionAd) {
            $parts += ('computer settings v{0} -> v{1}' -f $p.computerVersionAd, $c.computerVersionAd)
        }
        if ($parts.Count -gt 0) {
            $events.Add((New-ActivityEntry 'SettingsChanged' ('Settings changed: ' + ($parts -join ', ')) $c.modified $id $c.name))
        }
        if ("$($p.wmiFilter)" -ne "$($c.wmiFilter)") {
            $from = if ($p.wmiFilter) { "'$($p.wmiFilter)'" } else { 'none' }
            $to = if ($c.wmiFilter) { "'$($c.wmiFilter)'" } else { 'none' }
            $events.Add((New-ActivityEntry 'WmiFilterChanged' "WMI filter: $from -> $to" $c.modified $id $c.name))
        }
        if ("$($p.description)" -ne "$($c.description)") {
            $events.Add((New-ActivityEntry 'DescriptionChanged' 'Description changed' $c.modified $id $c.name))
        }
        if ("$($p.owner)" -ne "$($c.owner)") {
            $events.Add((New-ActivityEntry 'OwnerChanged' ('Owner: {0} -> {1}' -f $p.owner, $c.owner) $c.modified $id $c.name))
        }
        $prevPerms = @((Get-Items $p.permissions) | ForEach-Object { ConvertTo-PermissionKey $_ })
        $curPerms = @((Get-Items $c.permissions) | ForEach-Object { ConvertTo-PermissionKey $_ })
        $added = @($curPerms | Where-Object { $prevPerms -notcontains $_ })
        $removed = @($prevPerms | Where-Object { $curPerms -notcontains $_ })
        if ($added.Count -or $removed.Count) {
            $txt = @()
            if ($added.Count) { $txt += 'added ' + ($added -join ', ') }
            if ($removed.Count) { $txt += 'removed ' + ($removed -join ', ') }
            $events.Add((New-ActivityEntry 'PermissionsChanged' ('Permissions: ' + ($txt -join '; ')) $c.modified $id $c.name))
        }
    }
    foreach ($p in @($PrevGpos.Values | Sort-Object { $_.name })) {
        if (-not $p.deleted -and -not $CurGpos.ContainsKey($p.id)) {
            $events.Add((New-ActivityEntry 'GpoDeleted' 'GPO deleted (last backup is kept)' $RunIso $p.id $p.name))
        }
    }

    # --- Links
    $prevSomMap = @{}; foreach ($s in (Get-Items $PrevSoms)) { $prevSomMap[$s.dn] = $s }
    $curSomMap = @{}; foreach ($s in (Get-Items $CurSoms)) { $curSomMap[$s.dn] = $s }
    $allDns = @(@($prevSomMap.Keys) + @($curSomMap.Keys) | Sort-Object -Unique)

    foreach ($dn in $allDns) {
        $ps = $prevSomMap[$dn]
        $cs = $curSomMap[$dn]
        $path = if ($cs) { $cs.path } else { $ps.path }
        $time = if ($cs -and $cs.changed) { $cs.changed } else { $RunIso }
        $pl = @{}; foreach ($l in (Get-Items $(if ($ps) { $ps.links }))) { if ($l.gpoId) { $pl[$l.gpoId] = $l } }
        $cl = @{}; foreach ($l in (Get-Items $(if ($cs) { $cs.links }))) { if ($l.gpoId) { $cl[$l.gpoId] = $l } }

        foreach ($gid in @($cl.Keys | Sort-Object)) {
            $l = $cl[$gid]
            if (-not $pl.ContainsKey($gid)) {
                $state = if ($l.enabled) { 'enabled' } else { 'disabled' }
                if ($l.enforced) { $state += ', enforced' }
                $events.Add((New-ActivityEntry 'LinkAdded' "Linked to $path ($state)" $time $gid (& $nameOf $gid) $path $dn))
                continue
            }
            $o = $pl[$gid]
            if ([bool]$o.enabled -ne [bool]$l.enabled) {
                $t = if ($l.enabled) { 'LinkEnabled' } else { 'LinkDisabled' }
                $w = if ($l.enabled) { 'enabled' } else { 'disabled' }
                $events.Add((New-ActivityEntry $t "Link at $path $w" $time $gid (& $nameOf $gid) $path $dn))
            }
            if ([bool]$o.enforced -ne [bool]$l.enforced) {
                $t = if ($l.enforced) { 'LinkEnforced' } else { 'LinkUnenforced' }
                $w = if ($l.enforced) { 'enforced' } else { 'no longer enforced' }
                $events.Add((New-ActivityEntry $t "Link at $path $w" $time $gid (& $nameOf $gid) $path $dn))
            }
        }
        foreach ($gid in @($pl.Keys | Sort-Object)) {
            if (-not $cl.ContainsKey($gid)) {
                $events.Add((New-ActivityEntry 'LinkRemoved' "Link at $path removed" $time $gid (& $nameOf $gid) $path $dn))
            }
        }
        # Order: compare the relative order of links that exist in both runs.
        $common = @($pl.Keys | Where-Object { $cl.ContainsKey($_) })
        if ($common.Count -gt 1) {
            $before = @($common | Sort-Object { [int]$pl[$_].order })
            $after = @($common | Sort-Object { [int]$cl[$_].order })
            if (($before -join ',') -ne ($after -join ',')) {
                $names = @($cl.Keys | Sort-Object { [int]$cl[$_].order } | ForEach-Object { & $nameOf $_ })
                $events.Add((New-ActivityEntry 'LinkOrderChanged' ("Link order at {0} is now: {1}" -f $path, ($names -join ', ')) $time $null $null $path $dn))
            }
        }
        $pb = [bool]($ps -and $ps.blockInheritance)
        $cb = [bool]($cs -and $cs.blockInheritance)
        if ($pb -ne $cb) {
            $t = if ($cb) { 'InheritanceBlocked' } else { 'InheritanceUnblocked' }
            $w = if ($cb) { 'Inheritance blocked' } else { 'Inheritance no longer blocked' }
            $events.Add((New-ActivityEntry $t "$w at $path" $time $null $null $path $dn))
        }
    }

    # --- WMI filters
    $pw = @{}; foreach ($w in (Get-Items $PrevWmi)) { $pw[$w.id] = $w }
    $cw = @{}; foreach ($w in (Get-Items $CurWmi)) { $cw[$w.id] = $w }
    foreach ($id in @($cw.Keys | Sort-Object)) {
        $c = $cw[$id]
        $t = if ($c.changed) { $c.changed } else { $RunIso }
        if (-not $pw.ContainsKey($id)) {
            $events.Add((New-ActivityEntry 'WmiFilterCreated' "WMI filter '$($c.name)' created" $t -Target $c.name))
            continue
        }
        $o = $pw[$id]
        $oq = (@((Get-Items $o.queries) | ForEach-Object { "$($_.namespace)|$($_.query)" }) -join "`n")
        $nq = (@((Get-Items $c.queries) | ForEach-Object { "$($_.namespace)|$($_.query)" }) -join "`n")
        if ($o.name -ne $c.name -or "$($o.description)" -ne "$($c.description)" -or $oq -ne $nq) {
            $events.Add((New-ActivityEntry 'WmiFilterModified' "WMI filter '$($c.name)' modified" $t -Target $c.name))
        }
    }
    foreach ($id in @($pw.Keys | Sort-Object)) {
        if (-not $cw.ContainsKey($id)) {
            $events.Add((New-ActivityEntry 'WmiFilterDeleted' "WMI filter '$($pw[$id].name)' deleted" $RunIso -Target $pw[$id].name))
        }
    }

    return , $events.ToArray()
}

function Get-HealthFindings {
    param([hashtable]$CurGpos, $Soms)
    $findings = New-Object System.Collections.Generic.List[object]
    $add = {
        param($severity, $gpo, $message)
        $findings.Add([ordered]@{
                severity = $severity
                gpoId    = $(if ($gpo) { $gpo.id } else { $null })
                gpoName  = $(if ($gpo) { $gpo.name } else { $null })
                message  = $message
            })
    }
    foreach ($g in @($CurGpos.Values | Sort-Object { $_.name })) {
        $links = Get-Items $g.links
        if ([int]$g.userVersionAd -ne [int]$g.userVersionSysvol -or [int]$g.computerVersionAd -ne [int]$g.computerVersionSysvol) {
            & $add 'warning' $g ('AD and SYSVOL versions differ (user {0}/{1}, computer {2}/{3}): replication problem or damaged GPO' -f
                $g.userVersionAd, $g.userVersionSysvol, $g.computerVersionAd, $g.computerVersionSysvol)
        }
        $perms = Get-Items $g.permissions
        $apply = @($perms | Where-Object { $_.permission -eq 'GpoApply' -and -not $_.denied })
        if ($perms.Count -gt 0 -and $apply.Count -eq 0) {
            & $add 'warning' $g 'Applies to nobody: no trustee has the Apply Group Policy permission'
        }
        if ($links.Count -eq 0) {
            & $add 'info' $g 'Not linked anywhere'
        }
        elseif (@($links | Where-Object { $_.enabled }).Count -eq 0) {
            & $add 'info' $g 'All links are disabled'
        }
        if ($g.status -eq 'AllSettingsDisabled') {
            & $add 'info' $g 'All settings are disabled'
        }
        if ([int]$g.userVersionAd -eq 0 -and [int]$g.computerVersionAd -eq 0) {
            & $add 'info' $g 'Empty GPO: no settings have ever been saved'
        }
        if ($g.status -eq 'UserSettingsDisabled' -and [int]$g.userVersionAd -gt 0) {
            & $add 'info' $g 'User side is disabled but contains user settings'
        }
        if ($g.status -eq 'ComputerSettingsDisabled' -and [int]$g.computerVersionAd -gt 0) {
            & $add 'info' $g 'Computer side is disabled but contains computer settings'
        }
    }
    foreach ($s in (Get-Items $Soms)) {
        foreach ($l in (Get-Items $s.links)) {
            if ($l.gpoId -and -not $CurGpos.ContainsKey($l.gpoId)) {
                & $add 'warning' $null ('Link at {0} points to a GPO that does not exist ({{{1}}})' -f $s.path, $l.gpoId)
            }
        }
    }
    return , $findings.ToArray()
}

#endregion

#region Output ----------------------------------------------------------------

function New-CommitMessage {
    param($Events, [bool]$IsFirstRun, [int]$GpoCount)
    if ($IsFirstRun) { return "Initial GPO snapshot ($GpoCount GPOs)" }
    $list = Get-Items $Events
    if ($list.Count -eq 0) { return 'GPO backup: data refreshed' }
    $line = {
        param($e)
        $who = if ((Get-Items $e.by).Count) { ' (by ' + ((Get-Items $e.by) -join ', ') + ')' } else { '' }
        $subject = if ($e.gpoName) { "$($e.gpoName): " } else { '' }
        return "$subject$($e.detail)$who"
    }
    if ($list.Count -eq 1) { return (& $line $list[0]) }
    $gpoNames = @($list | ForEach-Object { $_.gpoName } | Where-Object { $_ -and $_ -notlike '{*' } | Sort-Object -Unique)
    $others = @($list | Where-Object { -not $_.gpoName -or $_.gpoName -like '{*' } | ForEach-Object { $_.target } | Where-Object { $_ } | Sort-Object -Unique)
    $names = @($gpoNames + @($others | Where-Object { $gpoNames -notcontains $_ }))
    $subject = 'GPO backup: {0} changes ({1})' -f $list.Count, (($names | Select-Object -First 4) -join ', ')
    if ($names.Count -gt 4) { $subject = $subject.TrimEnd(')') + ', ...)' }
    $body = @($list | Select-Object -First 100 | ForEach-Object { '- ' + (& $line $_) })
    if ($list.Count -gt 100) { $body += "- ... and $($list.Count - 100) more" }
    return ($subject + "`n`n" + ($body -join "`n"))
}

function New-RepoReadme {
    param($Gpos, $Activity, [string]$DomainDns, [string]$RunIso)
    $esc = { param($s) ("$s" -replace '\|', '\|') }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# GPO backup: $DomainDns")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine("Written by GpoBackup.ps1 on $env:COMPUTERNAME. Last update: $RunIso (UTC).")
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('Each GPO lives in `gpos/<GUID>/`: `gpo.json` (metadata, links, permissions), `report.xml` (settings) and `backup/` (native Backup-GPO backup).')
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('Restore: `Restore-GPO -Guid <GUID> -Path <clone>\gpos\<GUID>\backup`')
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('| GPO | GUID | Status | Links (enabled/total) | Modified |')
    [void]$sb.AppendLine('|---|---|---|---|---|')
    foreach ($g in @((Get-Items $Gpos) | Sort-Object { $_.name })) {
        $links = Get-Items $g.links
        $status = if ($g.deleted) { 'DELETED' } else { $g.status }
        [void]$sb.AppendLine(('| [{0}](gpos/{1}/gpo.json) | `{1}` | {2} | {3}/{4} | {5} |' -f
                (& $esc $g.name), $g.id, $status, @($links | Where-Object { $_.enabled }).Count, $links.Count, $g.modified))
    }
    [void]$sb.AppendLine()
    [void]$sb.AppendLine('## Recent changes')
    [void]$sb.AppendLine()
    $recent = @((Get-Items $Activity) | Select-Object -First 30)
    if ($recent.Count -eq 0) { [void]$sb.AppendLine('No changes recorded yet.') }
    foreach ($e in $recent) {
        $who = if ((Get-Items $e.by).Count) { ' (by ' + ((Get-Items $e.by) -join ', ') + ')' } else { '' }
        $subject = if ($e.gpoName) { "**$(& $esc $e.gpoName)**: " } else { '' }
        [void]$sb.AppendLine("- $($e.time): $subject$(& $esc $e.detail)$who")
    }
    return $sb.ToString() -replace "`r`n", "`n"
}

function New-HtmlReport {
    param([string]$TemplatePath, [string]$OutputPath, $Data)
    $template = [IO.File]::ReadAllText($TemplatePath, $script:Utf8NoBom)
    $json = ConvertTo-Json -InputObject $Data -Depth 12 -Compress
    $json = $json.Replace('</', '<\/')
    Write-TextFile -Path $OutputPath -Text ($template.Replace('__GPO_DATA__', $json))
}

#endregion

#region Git -------------------------------------------------------------------

function Invoke-Git {
    # Simple function on purpose: everything after the name lands in $args, including -c / -F.
    $gitArgs = @('-C', $script:DataPath) + $args
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $script:GitExe @gitArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previous }
    [pscustomobject]@{ Code = $code; Output = (@($output) -join "`n") }
}

function Assert-Git {
    param($Result, [string]$What)
    if ($Result.Code -ne 0) { throw "git $What failed (exit $($Result.Code)): $($Result.Output)" }
}

function Publish-GitRepository {
    param([hashtable]$GitCfg, [string]$Message, [string]$WorkPath)
    $status = [ordered]@{ enabled = $true; remote = $null; branch = $null; commit = $null; committed = $false; pushed = $null; error = $null }

    $exe = Get-Setting $GitCfg 'GitExe' ''
    if (-not $exe) {
        $cmd = Get-Command git.exe -ErrorAction SilentlyContinue
        if ($cmd) { $exe = $cmd.Source }
        elseif (Test-Path 'C:\Program Files\Git\cmd\git.exe') { $exe = 'C:\Program Files\Git\cmd\git.exe' }
    }
    if (-not $exe) { throw 'Git is enabled in config.psd1 but git.exe was not found. Install Git for Windows or set Git.GitExe.' }
    $script:GitExe = $exe

    $branch = Get-Setting $GitCfg 'Branch' 'main'
    $remote = Get-Setting $GitCfg 'Remote' ''
    $status.branch = $branch
    $status.remote = $remote

    if (-not (Test-Path -LiteralPath (Join-Path $script:DataPath '.git'))) {
        Assert-Git (Invoke-Git init -q) 'init'
        Assert-Git (Invoke-Git symbolic-ref HEAD "refs/heads/$branch") 'symbolic-ref'
    }
    Assert-Git (Invoke-Git config core.autocrlf false) 'config'
    Assert-Git (Invoke-Git config core.longpaths true) 'config'
    Assert-Git (Invoke-Git config core.quotepath false) 'config'

    if ($remote) {
        $current = Invoke-Git remote get-url origin
        if ($current.Code -ne 0) { Assert-Git (Invoke-Git remote add origin $remote) 'remote add' }
        elseif ($current.Output.Trim() -ne $remote) { Assert-Git (Invoke-Git remote set-url origin $remote) 'remote set-url' }
    }

    $envNames = @()
    try {
        # Credentials only live in environment variables of this process, never in .git/config.
        $tokenFile = Get-Setting $GitCfg 'TokenFile' ''
        $sshKey = Get-Setting $GitCfg 'SshKeyFile' ''
        if ($tokenFile) {
            $token = ([IO.File]::ReadAllText($tokenFile)).Trim()
            $user = Get-Setting $GitCfg 'TokenUser' 'gpo-backup'
            $basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${user}:$token"))
            $env:GIT_CONFIG_COUNT = '1'
            $env:GIT_CONFIG_KEY_0 = 'http.extraHeader'
            $env:GIT_CONFIG_VALUE_0 = "Authorization: Basic $basic"
            $envNames += 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0'
        }
        elseif ($sshKey) {
            $key = $sshKey -replace '\\', '/'
            $knownHosts = (Join-Path (Split-Path -Parent $sshKey) 'known_hosts') -replace '\\', '/'
            $env:GIT_SSH_COMMAND = "ssh -i '$key' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile='$knownHosts'"
            $envNames += 'GIT_SSH_COMMAND'
        }
        $env:GIT_TERMINAL_PROMPT = '0'
        $envNames += 'GIT_TERMINAL_PROMPT'

        # First run against a remote that already has commits (e.g. a README made in Gitea):
        # build on top of it instead of creating a history that cannot be pushed.
        $hasHead = (Invoke-Git rev-parse --verify -q HEAD).Code -eq 0
        if ($remote -and -not $hasHead) {
            $fetch = Invoke-Git fetch -q origin $branch
            if ($fetch.Code -eq 0) { Assert-Git (Invoke-Git reset -q --mixed FETCH_HEAD) 'reset' }
        }

        Assert-Git (Invoke-Git add -A) 'add'
        $pending = Invoke-Git status --porcelain
        Assert-Git $pending 'status'
        if ($pending.Output.Trim()) {
            $msgFile = Join-Path $WorkPath 'commit-message.txt'
            Write-TextFile -Path $msgFile -Text $Message
            $name = Get-Setting $GitCfg 'AuthorName' 'GPO Backup'
            $mail = Get-Setting $GitCfg 'AuthorEmail' 'gpo-backup@localhost'
            Assert-Git (Invoke-Git -c "user.name=$name" -c "user.email=$mail" commit -q -F $msgFile) 'commit'
            Remove-Item -LiteralPath $msgFile -Force -ErrorAction SilentlyContinue
            $status.committed = $true
        }
        $head = Invoke-Git rev-parse --short HEAD
        if ($head.Code -eq 0) { $status.commit = $head.Output.Trim() }

        if ($remote -and $status.commit) {
            # Push every run, so a failed push is caught up next time.
            $push = Invoke-Git push -q origin "HEAD:refs/heads/$branch"
            $status.pushed = ($push.Code -eq 0)
            if (-not $status.pushed) {
                $status.error = $push.Output
                Write-Log "git push failed, commits stay local and are pushed next run: $($push.Output)" 'WARN'
            }
        }
    }
    finally {
        foreach ($n in $envNames) { Remove-Item -Path "Env:\$n" -ErrorAction SilentlyContinue }
    }
    return $status
}

#endregion

#region Main ------------------------------------------------------------------

function Invoke-GpoBackup {
    param([string]$ConfigPath)

    $runTime = (Get-Date).ToUniversalTime()
    $runIso = $runTime.ToString('yyyy-MM-ddTHH:mm:ssZ')

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config file not found: $ConfigPath (copy config.example.psd1 to config.psd1 and adjust it)"
    }
    $config = Import-PowerShellDataFile -LiteralPath $ConfigPath

    $basePath = Get-Setting $config 'BasePath' $PSScriptRoot
    $script:DataPath = Get-Setting $config 'DataPath' (Join-Path $basePath 'data')
    $reportPath = Get-Setting $config 'ReportPath' (Join-Path $basePath 'report')
    $logPath = Get-Setting $config 'LogPath' (Join-Path $basePath 'logs')
    $stateFile = Join-Path $basePath 'state.json'
    $templatePath = Join-Path $PSScriptRoot 'report-template.html'
    $domain = Get-Setting $config 'Domain' ''
    $server = Get-Setting $config 'Server' ''
    $nativeBackup = [bool](Get-Setting $config 'NativeBackup' $true)
    $htmlSettings = [bool](Get-Setting $config 'HtmlSettingsReports' $true)
    $logRetention = [int](Get-Setting $config 'LogRetentionDays' 30)
    $activityRetention = [int](Get-Setting $config 'ActivityRetentionDays' 0)
    $auditCfg = Get-Setting $config 'Audit' @{}
    $gitCfg = Get-Setting $config 'Git' @{}
    $auditEnabled = [bool](Get-Setting $auditCfg 'Enabled' $false)
    $gitEnabled = [bool](Get-Setting $gitCfg 'Enabled' $false)

    foreach ($p in $basePath, $script:DataPath, $reportPath, $logPath) {
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    $script:LogFile = Join-Path $logPath ('gpobackup-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd'))
    Write-Log "GpoBackup $script:ScriptVersion started on $env:COMPUTERNAME as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    Import-Module GroupPolicy -ErrorAction Stop
    $gpParams = @{}
    if ($domain) { $gpParams.Domain = $domain }
    if ($server) { $gpParams.Server = $server }
    $script:LdapPrefix = if ($server) { $server } elseif ($domain) { $domain } else { '' }

    # --- Directory basics
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry (Get-LdapPath 'RootDSE')
    $defaultNC = [string]$rootDse.Properties['defaultNamingContext'][0]
    $configNC = [string]$rootDse.Properties['configurationNamingContext'][0]
    $queriedDc = [string]$rootDse.Properties['dnsHostName'][0]
    $rootDse.Dispose()
    $domainDns = (($defaultNC -split ',') | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
    Write-Log "Domain $domainDns, reading from $queriedDc"

    # --- Previous run
    $gposDir = Join-Path $script:DataPath 'gpos'
    $prevGpos = @{}
    if (Test-Path -LiteralPath $gposDir) {
        foreach ($dir in Get-ChildItem -LiteralPath $gposDir -Directory) {
            $rec = Read-JsonFile (Join-Path $dir.FullName 'gpo.json')
            if ($rec -and $rec.id) { $prevGpos[$rec.id] = $rec }
        }
    }
    $isFirstRun = $prevGpos.Count -eq 0
    $prevSoms = Read-JsonArray (Join-Path $script:DataPath 'links.json')
    $prevWmi = Read-JsonArray (Join-Path $script:DataPath 'wmi-filters.json')
    $activity = Read-JsonArray (Join-Path $script:DataPath 'activity.json')
    $state = Read-JsonFile $stateFile

    # --- Links and WMI filters
    $soms = Get-SomInventory -DefaultNC $defaultNC -ConfigNC $configNC
    $wmiFilters = Get-WmiFilterInventory -DefaultNC $defaultNC
    $linksByGpo = @{}
    foreach ($s in $soms) {
        foreach ($l in $s.links) {
            if (-not $l.gpoId) { continue }
            if (-not $linksByGpo.ContainsKey($l.gpoId)) { $linksByGpo[$l.gpoId] = New-Object System.Collections.Generic.List[object] }
            $linksByGpo[$l.gpoId].Add([ordered]@{
                    som      = $s.path
                    somDn    = $s.dn
                    somType  = $s.type
                    order    = $l.order
                    enabled  = $l.enabled
                    enforced = $l.enforced
                })
        }
    }
    Write-Log ("{0} linked locations, {1} WMI filters" -f $soms.Count, $wmiFilters.Count)

    # --- GPOs
    $liveGpos = @(Get-GPO -All @gpParams | Sort-Object { $_.DisplayName })
    Write-Log "$($liveGpos.Count) GPOs found"
    $current = @{}
    $backedUp = 0
    foreach ($g in $liveGpos) {
        $id = $g.Id.ToString().ToLowerInvariant()
        $gpoDir = Join-Path $gposDir $id

        $perms = @()
        try {
            $perms = @(Get-GPPermission -Guid $g.Id -All @gpParams | ForEach-Object {
                    $name = if ($_.Trustee.Name) {
                        if ($_.Trustee.Domain) { "$($_.Trustee.Domain)\$($_.Trustee.Name)" } else { $_.Trustee.Name }
                    }
                    else { [string]$_.Trustee.Sid }
                    [ordered]@{
                        trustee    = $name
                        sid        = [string]$_.Trustee.Sid
                        type       = [string]$_.Trustee.SidType
                        permission = [string]$_.Permission
                        denied     = [bool]$_.Denied
                        inherited  = [bool]$_.Inherited
                    }
                } | Sort-Object { "$($_.trustee)|$($_.permission)" })
        }
        catch { Write-Log "Permissions of '$($g.DisplayName)' could not be read: $($_.Exception.Message)" 'WARN' }

        $links = @()
        if ($linksByGpo.ContainsKey($id)) { $links = @($linksByGpo[$id] | Sort-Object { "$($_.som)|$($_.order)" }) }

        $rec = [ordered]@{
            id                    = $id
            name                  = $g.DisplayName
            domain                = $g.DomainName
            status                = [string]$g.GpoStatus
            description           = $g.Description
            owner                 = $g.Owner
            created               = (ConvertTo-IsoDate $g.CreationTime)
            modified              = (ConvertTo-IsoDate $g.ModificationTime)
            userVersionAd         = [int]$g.User.DSVersion
            userVersionSysvol     = [int]$g.User.SysvolVersion
            computerVersionAd     = [int]$g.Computer.DSVersion
            computerVersionSysvol = [int]$g.Computer.SysvolVersion
            wmiFilter             = $(if ($g.WmiFilter) { $g.WmiFilter.Name } else { $null })
            permissions           = $perms
            links                 = $links
            deleted               = $false
            deletedDetected       = $null
        }
        $current[$id] = $rec

        $prev = $null
        if ($prevGpos.ContainsKey($id)) { $prev = $prevGpos[$id] }
        $changed = ($null -eq $prev) -or [bool]$prev.deleted -or
        ($prev.modified -ne $rec.modified) -or
        ([int]$prev.userVersionAd -ne $rec.userVersionAd) -or ([int]$prev.computerVersionAd -ne $rec.computerVersionAd) -or
        ([int]$prev.userVersionSysvol -ne $rec.userVersionSysvol) -or ([int]$prev.computerVersionSysvol -ne $rec.computerVersionSysvol)

        Write-JsonFile -Path (Join-Path $gpoDir 'gpo.json') -Object $rec

        # Settings report (links and read time stripped, so it only changes when the GPO changes)
        $xmlFile = Join-Path $gpoDir 'report.xml'
        if ($changed -or -not (Test-Path -LiteralPath $xmlFile)) {
            try {
                $xml = [string](Get-GPOReport -Guid $g.Id -ReportType Xml @gpParams)
                $xml = $xml -replace '<ReadTime>[^<]*</ReadTime>\s*', ''
                $xml = $xml -replace '(?s)\s*<LinksTo>.*?</LinksTo>', ''
                $xml = $xml -replace 'encoding="utf-16"', 'encoding="utf-8"'
                Write-TextFile -Path $xmlFile -Text (($xml -replace "`r`n", "`n").TrimEnd() + "`n")
            }
            catch { Write-Log "Settings report of '$($g.DisplayName)' failed: $($_.Exception.Message)" 'WARN' }
        }

        if ($htmlSettings) {
            $htmlFile = Join-Path (Join-Path $reportPath 'gpos') "$id.html"
            if ($changed -or -not (Test-Path -LiteralPath $htmlFile)) {
                try {
                    $htmlDir = Split-Path -Parent $htmlFile
                    if (-not (Test-Path -LiteralPath $htmlDir)) { New-Item -ItemType Directory -Path $htmlDir -Force | Out-Null }
                    Get-GPOReport -Guid $g.Id -ReportType Html -Path $htmlFile @gpParams
                }
                catch { Write-Log "HTML report of '$($g.DisplayName)' failed: $($_.Exception.Message)" 'WARN' }
            }
        }

        if ($nativeBackup) {
            $backupDir = Join-Path $gpoDir 'backup'
            $hasBackup = (Test-Path -LiteralPath $backupDir) -and @(Get-ChildItem -LiteralPath $backupDir -Directory).Count -gt 0
            if ($changed -or -not $hasBackup) {
                try {
                    if (Test-Path -LiteralPath $backupDir) { Remove-Item -LiteralPath $backupDir -Recurse -Force }
                    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                    Backup-GPO -Guid $g.Id -Path $backupDir -Comment "GpoBackup $runIso" @gpParams | Out-Null
                    $backedUp++
                }
                catch { Write-Log "Backup-GPO of '$($g.DisplayName)' failed: $($_.Exception.Message)" 'WARN' }
            }
        }
    }
    Write-Log "$backedUp native backups written"

    # --- Deleted GPOs keep their folder and last backup
    $allGpos = New-Object System.Collections.Generic.List[object]
    foreach ($r in $current.Values) { $allGpos.Add($r) }
    foreach ($id in @($prevGpos.Keys)) {
        if ($current.ContainsKey($id)) { continue }
        $p = $prevGpos[$id]
        if (-not $p.deleted) {
            $p.deleted = $true
            $p.deletedDetected = $runIso
            $p.links = @()
            Write-JsonFile -Path (Join-Path (Join-Path $gposDir $id) 'gpo.json') -Object $p
            Write-Log "GPO '$($p.name)' ($id) no longer exists, marked as deleted"
        }
        $allGpos.Add($p)
    }

    # --- Changes
    if ($isFirstRun) {
        $newEvents = @(New-ActivityEntry 'Baseline' ("Initial snapshot: {0} GPOs, {1} linked locations, {2} WMI filters" -f
                $current.Count, $soms.Count, $wmiFilters.Count) $runIso)
    }
    else {
        $newEvents = Compare-GpoState -PrevGpos $prevGpos -CurGpos $current -PrevSoms $prevSoms -CurSoms $soms `
            -PrevWmi $prevWmi -CurWmi $wmiFilters -RunIso $runIso
    }

    if ($auditEnabled -and -not $isFirstRun -and $newEvents.Count -gt 0) {
        $since = $runTime.AddHours(-24)
        if ($state -and $state.lastRun) { $since = ([datetime]$state.lastRun).ToUniversalTime().AddMinutes(-5) }
        $dcs = Get-Items (Get-Setting $auditCfg 'DomainControllers' @())
        try {
            $audit = Get-GpoAuditEvents -Since $since.ToLocalTime() -DomainControllers $dcs -DefaultNC $defaultNC
            Write-Log "$($audit.Count) relevant audit events since $($since.ToString('u'))"
            foreach ($e in $newEvents) {
                $hits = @()
                if ($e.targetDn) { $hits = @($audit | Where-Object { $_.objectDn -eq $e.targetDn }) }
                elseif ($e.gpoId) { $hits = @($audit | Where-Object { $_.objectDn -like "*{$($e.gpoId)}*" }) }
                $e.by = @($hits | ForEach-Object { $_.user } | Sort-Object -Unique)
            }
        }
        catch { Write-Log "Audit lookup failed: $($_.Exception.Message)" 'WARN' }
    }
    Write-Log "$($newEvents.Count) changes detected"

    $allActivity = @(@($newEvents | Sort-Object { $_.time } -Descending) + @($activity))
    if ($activityRetention -gt 0) {
        $cutoff = $runTime.AddDays(-$activityRetention).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $allActivity = @($allActivity | Where-Object { "$($_.time)" -ge $cutoff })
    }
    $health = Get-HealthFindings -CurGpos $current -Soms $soms

    # --- Data files (the Git repository)
    Write-JsonFile -Path (Join-Path $script:DataPath 'links.json') -Object $soms
    Write-JsonFile -Path (Join-Path $script:DataPath 'wmi-filters.json') -Object $wmiFilters
    Write-JsonFile -Path (Join-Path $script:DataPath 'activity.json') -Object $allActivity
    Write-TextFile -Path (Join-Path $script:DataPath '.gitattributes') -Text "* -text`n"
    Write-TextFile -Path (Join-Path $script:DataPath '.gitignore') -Text "secrets/`n*.token`n*.key`nid_*`n"
    Write-TextFile -Path (Join-Path $script:DataPath 'README.md') -Text (New-RepoReadme -Gpos $allGpos -Activity $allActivity -DomainDns $domainDns -RunIso $runIso)

    # --- Git
    $gitStatus = [ordered]@{ enabled = $false }
    if ($gitEnabled) {
        try {
            $message = New-CommitMessage -Events $newEvents -IsFirstRun $isFirstRun -GpoCount $current.Count
            $gitStatus = Publish-GitRepository -GitCfg $gitCfg -Message $message -WorkPath $basePath
            Write-Log ("Git: commit {0}, new commit: {1}, pushed: {2}" -f $gitStatus.commit, $gitStatus.committed, $gitStatus.pushed)
        }
        catch {
            Write-Log "Git step failed: $($_.Exception.Message)" 'WARN'
            $gitStatus = [ordered]@{ enabled = $true; error = $_.Exception.Message }
        }
    }

    # --- HTML report
    $reportData = [ordered]@{
        generated           = $runIso
        domain              = $domainDns
        dc                  = $queriedDc
        host                = $env:COMPUTERNAME
        version             = $script:ScriptVersion
        dataPath            = $script:DataPath
        nativeBackup        = $nativeBackup
        htmlSettingsReports = $htmlSettings
        auditEnabled        = $auditEnabled
        warnings            = $script:WarningCount
        git                 = $gitStatus
        gpos                = @($allGpos | Sort-Object { $_.name })
        soms                = $soms
        wmiFilters          = $wmiFilters
        health              = $health
        activity            = @($allActivity | Select-Object -First 5000)
    }
    New-HtmlReport -TemplatePath $templatePath -OutputPath (Join-Path $reportPath 'index.html') -Data $reportData
    Write-Log "Report written to $(Join-Path $reportPath 'index.html')"

    # --- State and cleanup
    Write-JsonFile -Path $stateFile -Object ([ordered]@{ lastRun = $runIso; version = $script:ScriptVersion; warnings = $script:WarningCount })
    if ($logRetention -gt 0) {
        Get-ChildItem -LiteralPath $logPath -Filter 'gpobackup-*.log' |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$logRetention) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    Write-Log "Finished with $script:WarningCount warning(s)"
}

#endregion

# Dot-sourcing (". .\GpoBackup.ps1") only loads the functions, e.g. for tests.
if ($MyInvocation.InvocationName -ne '.') {
    $mutex = New-Object System.Threading.Mutex($false, 'Global\GpoBackup')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) {
            Write-Host 'Another GpoBackup run is still active, exiting.'
            exit 0
        }
        Invoke-GpoBackup -ConfigPath $ConfigPath
        exit 0
    }
    catch {
        Write-Log "FAILED: $($_.Exception.Message)" 'ERROR'
        Write-Log $_.ScriptStackTrace 'ERROR'
        exit 1
    }
    finally {
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
