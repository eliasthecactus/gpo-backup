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
      6. builds report\index.html,
      7. optionally mails the changes to one or more recipients.

    All settings live in config.psd1 next to this script.

.PARAMETER ConfigPath
    Path to the configuration file. Default: config.psd1 next to the script.

.PARAMETER TestMail
    Only sends a test mail with the Mail settings of the config file, then exits.

.EXAMPLE
    .\GpoBackup.ps1
    .\GpoBackup.ps1 -ConfigPath D:\GpoBackup\config.psd1
    .\GpoBackup.ps1 -TestMail
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.psd1'),
    [switch]$TestMail
)

$ErrorActionPreference = 'Stop'
$script:ScriptVersion = '1.4.1'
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

#region Settings (report.xml -> readable list) ---------------------------------

$script:AccountPolicyNames = @{
    MaximumPasswordAge    = 'Maximum password age (days)'
    MinimumPasswordAge    = 'Minimum password age (days)'
    MinimumPasswordLength = 'Minimum password length'
    PasswordHistorySize   = 'Enforce password history'
    PasswordComplexity    = 'Password must meet complexity requirements'
    ClearTextPassword     = 'Store passwords using reversible encryption'
    LockoutBadCount       = 'Account lockout threshold'
    LockoutDuration       = 'Account lockout duration (minutes)'
    ResetLockoutCount     = 'Reset account lockout counter after (minutes)'
    MaxTicketAge          = 'Maximum lifetime for user ticket (hours)'
    MaxRenewAge           = 'Maximum lifetime for user ticket renewal (days)'
    MaxServiceAge         = 'Maximum lifetime for service ticket (minutes)'
    MaxClockSkew          = 'Maximum tolerance for computer clock synchronization (minutes)'
    TicketValidateClient  = 'Enforce user logon restrictions'
}
$script:GppTypeNames = @{
    Drive = 'Drive'; SharedPrinter = 'Shared printer'; PortPrinter = 'TCP/IP printer'; LocalPrinter = 'Local printer'
    Registry = 'Registry'; File = 'File'; Folder = 'Folder'; Shortcut = 'Shortcut'; Group = 'Local group'; User = 'Local user'
    TaskV2 = 'Scheduled task'; Task = 'Scheduled task'; ImmediateTaskV2 = 'Immediate task'; ImmediateTask = 'Immediate task'
    EnvironmentVariable = 'Environment variable'; IniFile = 'INI file'; NTService = 'Service'; NetShare = 'Network share'
    DataSource = 'Data source'; PowerScheme = 'Power plan'; Device = 'Device'
}
$script:GppActions = @{ C = 'Create'; R = 'Replace'; U = 'Update'; D = 'Delete' }
$script:AreaNames = @{
    'Registry'                     = 'Administrative Templates'
    'Security'                     = 'Security Settings'
    'Advanced Audit Configuration' = 'Advanced Audit Policy'
}
$script:XmlNoise = @('clsid', 'uid', 'image', 'changed', 'bypassErrors', 'removePolicy', 'userContext', 'status', 'Explain', 'Supported')

function Get-XmlChild {
    param($Node, [string]$Name)
    if ($null -eq $Node) { return $null }
    foreach ($c in $Node.ChildNodes) {
        if ($c.NodeType -eq [System.Xml.XmlNodeType]::Element -and $c.LocalName -eq $Name) { return $c }
    }
    return $null
}

function Get-XmlChildren {
    param($Node, [string]$Name = '')
    if ($null -eq $Node) { return }
    foreach ($c in $Node.ChildNodes) {
        if ($c.NodeType -eq [System.Xml.XmlNodeType]::Element -and (-not $Name -or $c.LocalName -eq $Name)) { $c }
    }
}

function Get-XmlText {
    param($Node, [string]$Name)
    $c = Get-XmlChild $Node $Name
    if ($null -eq $c) { return $null }
    $t = "$($c.InnerText)".Trim()
    if ($t -eq '') { return $null }
    return $t
}

function Get-XmlAttr {
    param($Node, [string]$Name)
    if ($null -eq $Node -or $null -eq $Node.Attributes) { return $null }
    $a = $Node.Attributes.GetNamedItem($Name)
    if ($null -ne $a -and $a.Value -ne '') { return $a.Value }
    return $null
}

function Get-FirstText {
    param($Node, [string[]]$Names)
    foreach ($n in $Names) {
        $t = Get-XmlText $Node $n
        if ($null -ne $t) { return $t }
    }
    return $null
}

function Format-SettingBool {
    param($Text)
    if ($Text -eq 'true') { return 'Enabled' }
    if ($Text -eq 'false') { return 'Disabled' }
    return $Text
}

function Limit-Text {
    param([string]$Text, [int]$Max = 400)
    if ($null -eq $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max - 3) + '...' }
    return $t
}

function Join-XmlValues {
    # Text of all <Name>/<Value>/<String> children, e.g. members of a user right.
    # -Sort for lists without a meaning of order (Get-GPOReport lists members in a different order after each save).
    param($Node, [string]$ChildName, [string]$TextChild = '', [switch]$Sort)
    $values = foreach ($c in @(Get-XmlChildren $Node $ChildName)) {
        if ($TextChild) { Get-XmlText $c $TextChild } else { "$($c.InnerText)".Trim() }
    }
    $values = @($values | Where-Object { $_ })
    if ($Sort) { $values = @($values | Sort-Object { $_.ToLowerInvariant() } -Unique) }
    return ($values -join ', ')
}

function Get-ListItems {
    # 'a, b' or 'members: a, b; member of: c' -> single items, for comparing member lists without their order.
    param([string]$Value)
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($part in ($Value -split '; ')) {
        $label = ''
        $body = $part
        if ($part -match '^(members|member of): (.*)$') { $label = $Matches[1] + ': '; $body = $Matches[2] }
        foreach ($i in ($body -split ', ')) {
            $t = $i.Trim()
            if ($t -and $t -notin '(no one)', '(no members)') { $items.Add($label + $t) }
        }
    }
    return , $items.ToArray()
}

function Get-PolicyElementValue {
    # Value of one option inside an Administrative Templates policy (drop-down, text, list, check box ...).
    param($Element)
    $v = Get-XmlChild $Element 'Value'
    if ($v) {
        $items = @(Get-XmlChildren $v 'Element')
        if ($items.Count) {
            $texts = foreach ($i in $items) {
                $n = Get-XmlText $i 'Name'
                $d = Get-XmlText $i 'Data'
                if ($n -and $d -and $n -ne $d) { "$n=$d" } elseif ($d) { $d } else { $n }
            }
            return (@($texts | Where-Object { $_ }) -join ', ')
        }
        $strings = @(Get-XmlChildren $v 'String')
        if ($strings.Count) { return (Join-XmlValues $v 'String') }
        $name = Get-XmlText $v 'Name'
        if ($name) { return $name }
        return "$($v.InnerText)".Trim()
    }
    return (Get-XmlText $Element 'State')
}

function Get-LeafPairs {
    # Fallback for unknown setting types: "Field: value" for every leaf below a node.
    param($Node, [string]$Skip = '', [int]$Max = 25)
    $pairs = New-Object System.Collections.Generic.List[string]
    $nodes = New-Object System.Collections.Generic.List[object]
    # Depth-first in document order.
    $walk = {
        param($n)
        $nodes.Add($n)
        foreach ($c in @(Get-XmlChildren $n)) { & $walk $c }
    }
    & $walk $Node
    foreach ($n in $nodes) {
        if ($pairs.Count -ge $Max) { break }
        if ($script:XmlNoise -contains $n.LocalName) { continue }
        if ($null -ne $n.Attributes) {
            foreach ($a in $n.Attributes) {
                if ($a.Prefix -eq 'xmlns' -or $a.LocalName -eq 'xmlns' -or $a.Prefix -eq 'xsi' -or $a.Value -eq '') { continue }
                if ($script:XmlNoise -contains $a.LocalName -or $a.LocalName -eq 'cpassword') { continue }
                $pairs.Add("$($a.LocalName)=$($a.Value)")
            }
        }
        if ($n -ne $Node -and @(Get-XmlChildren $n).Count -eq 0) {
            $t = "$($n.InnerText)".Trim()
            if ($t -and -not ($n.LocalName -eq 'Name' -and $t -eq $Skip)) { $pairs.Add("$($n.LocalName): $t") }
        }
    }
    return ($pairs -join '; ')
}

function ConvertFrom-GppItem {
    # Group Policy Preferences item: an element with a <Properties> child (drive, printer, registry, user ...).
    param($Item)
    $props = Get-XmlChild $Item 'Properties'
    $type = $Item.LocalName
    $typeName = if ($script:GppTypeNames.ContainsKey($type)) { $script:GppTypeNames[$type] } else { $type }
    $name = Get-XmlAttr $Item 'name'
    if ($type -eq 'Registry') {
        $parts = @(@((Get-XmlAttr $props 'hive'), (Get-XmlAttr $props 'key'), (Get-XmlAttr $props 'name')) | Where-Object { $_ })
        if ($parts.Count) { $name = $parts -join '\' }
    }
    $flag = $null
    $details = @()
    $action = Get-XmlAttr $props 'action'
    if ($action) { $details += $(if ($script:GppActions.ContainsKey($action)) { $script:GppActions[$action] } else { $action }) }
    if ($null -ne $props) {
        foreach ($a in $props.Attributes) {
            if ($a.LocalName -eq 'action' -or $a.Value -eq '' -or $script:XmlNoise -contains $a.LocalName) { continue }
            # Leave out switches that are off / unchanged and, for registry items, what is already in the name.
            if (($a.Value -eq '0' -and $a.LocalName -ne 'value') -or $a.Value -eq 'NOCHANGE') { continue }
            if ($type -eq 'Registry' -and @('hive', 'key', 'name') -contains $a.LocalName) { continue }
            if ($a.LocalName -eq 'cpassword') {
                $details += 'password stored (cpassword, readable by all domain users, MS14-025)'
                $flag = 'cpassword'
                continue
            }
            $details += "$($a.LocalName)=$($a.Value)"
        }
        $members = Get-XmlChild $props 'Members'
        if ($members) {
            $m = foreach ($x in @(Get-XmlChildren $members 'Member')) { ('{0} {1}' -f (Get-XmlAttr $x 'action'), (Get-XmlAttr $x 'name')).Trim() }
            if (@($m).Count) { $details += 'members: ' + (@($m) -join ', ') }
        }
    }
    $filters = Get-XmlChild $Item 'Filters'
    if ($filters) {
        $f = foreach ($x in @(Get-XmlChildren $filters)) {
            $what = $x.LocalName -replace '^Filter', ''
            $target = Get-XmlAttr $x 'name'
            if (-not $target) { $target = Get-LeafPairs $x -Max 4 }
            $neg = if ((Get-XmlAttr $x 'not') -eq '1') { 'NOT ' } else { '' }
            ("$neg$what $target").Trim()
        }
        if (@($f).Count) { $details += 'targeting: ' + (@($f) -join ' AND ') }
    }
    if ((Get-XmlAttr $Item 'disabled') -eq '1') { $details += 'item disabled' }
    $label = if ($name) { "${typeName}: $name" } else { $typeName }
    return [ordered]@{ name = $label; value = ($details -join '; '); flag = $flag; gpp = $true }
}

function ConvertFrom-SettingNode {
    # One child of an <Extension> element -> zero or more settings.
    param($Node)
    $ln = $Node.LocalName
    switch ($ln) {
        'Policy' {
            $name = Get-XmlText $Node 'Name'
            $cat = Get-XmlText $Node 'Category'
            $parts = @(Get-XmlText $Node 'State')
            foreach ($c in @(Get-XmlChildren $Node)) {
                if (@('Name', 'State', 'Explain', 'Supported', 'Category', 'Text', 'Comment') -contains $c.LocalName) { continue }
                $l = Get-XmlText $c 'Name'
                if ($l) { $l = $l.Trim().TrimEnd(':').Trim() }
                $val = Get-PolicyElementValue $c
                if ($l -and "$val" -ne '') { $parts += "${l}: $val" }
                elseif ("$val" -ne '') { $parts += $val }
            }
            [ordered]@{ name = $(if ($cat) { "$cat > $name" } else { $name }); value = (@($parts | Where-Object { $_ }) -join '; ') }
            return
        }
        'RegistrySetting' {
            $key = Get-XmlText $Node 'KeyPath'
            $v = Get-XmlChild $Node 'Value'
            $vn = Get-XmlText $v 'Name'
            $data = $null
            foreach ($c in @(Get-XmlChildren $v)) { if ($c.LocalName -ne 'Name') { $data = "$($c.InnerText)".Trim(); break } }
            $label = if ($vn) { "$key\$vn" } else { $key }
            [ordered]@{ name = "Extra registry settings > $label"; value = "$data" }
            return
        }
        'Account' {
            $raw = Get-XmlText $Node 'Name'
            $friendly = if ($script:AccountPolicyNames.ContainsKey($raw)) { $script:AccountPolicyNames[$raw] } else { $raw }
            $type = Get-XmlText $Node 'Type'
            $val = Get-FirstText $Node 'SettingNumber', 'SettingString'
            if ($null -eq $val) { $val = Format-SettingBool (Get-XmlText $Node 'SettingBoolean') }
            [ordered]@{ name = $(if ($type) { "$type policy > $friendly" } else { $friendly }); value = "$val" }
            return
        }
        'SecurityOptions' {
            $display = Get-XmlChild $Node 'Display'
            $label = Get-XmlText $display 'Name'
            if (-not $label) { $label = Get-FirstText $Node 'SystemAccessPolicyName', 'KeyName' }
            $value = $null
            if ($display) {
                $b = Get-XmlText $display 'DisplayBoolean'
                if ($null -ne $b) { $value = Format-SettingBool $b }
                if ($null -eq $value) { $value = Get-FirstText $display 'DisplayNumber', 'DisplayString' }
                if ($null -eq $value -and (Get-XmlChild $display 'DisplayStrings')) { $value = Join-XmlValues (Get-XmlChild $display 'DisplayStrings') 'Value' }
                if ($null -eq $value -and (Get-XmlChild $display 'DisplayFields')) {
                    $value = (@(foreach ($f in @(Get-XmlChildren (Get-XmlChild $display 'DisplayFields') 'Field')) {
                                '{0}: {1}' -f (Get-XmlText $f 'Name'), (Get-XmlText $f 'Value') }) -join '; ')
                }
                $units = Get-XmlText $display 'Units'
                if ($null -ne $value -and $units) { $value = "$value $units" }
            }
            if ($null -eq $value) { $value = Get-FirstText $Node 'SettingNumber', 'SettingString' }
            if ($null -eq $value -and (Get-XmlChild $Node 'SettingBoolean')) { $value = Format-SettingBool (Get-XmlText $Node 'SettingBoolean') }
            if ($null -eq $value -and (Get-XmlChild $Node 'SettingStrings')) { $value = Join-XmlValues (Get-XmlChild $Node 'SettingStrings') 'Value' }
            [ordered]@{ name = "Security options > $label"; value = "$value" }
            return
        }
        'UserRightsAssignment' {
            $members = Join-XmlValues $Node 'Member' 'Name' -Sort
            [ordered]@{ name = 'User rights > ' + (Get-XmlText $Node 'Name'); value = $(if ($members) { $members } else { '(no one)' }); list = $true }
            return
        }
        'Audit' {
            $s = (Get-XmlText $Node 'SuccessAttempts') -eq 'true'
            $f = (Get-XmlText $Node 'FailureAttempts') -eq 'true'
            $v = if ($s -and $f) { 'Success, Failure' } elseif ($s) { 'Success' } elseif ($f) { 'Failure' } else { 'No auditing' }
            [ordered]@{ name = 'Audit policy > ' + (Get-XmlText $Node 'Name'); value = $v }
            return
        }
        'AuditSetting' {
            $map = @{ '0' = 'No auditing'; '1' = 'Success'; '2' = 'Failure'; '3' = 'Success and Failure' }
            $raw = Get-XmlText $Node 'SettingValue'
            [ordered]@{ name = (Get-XmlText $Node 'SubcategoryName'); value = $(if ($map.ContainsKey("$raw")) { $map["$raw"] } else { "$raw" }) }
            return
        }
        'EventLog' {
            $val = Get-FirstText $Node 'SettingNumber', 'SettingString'
            if ($null -eq $val) { $val = Format-SettingBool (Get-XmlText $Node 'SettingBoolean') }
            [ordered]@{ name = 'Event log > {0} > {1}' -f (Get-XmlText $Node 'Log'), (Get-XmlText $Node 'Name'); value = "$val" }
            return
        }
        'RestrictedGroups' {
            $group = Get-XmlText (Get-XmlChild $Node 'GroupName') 'Name'
            $parts = @()
            $m = Join-XmlValues $Node 'Member' 'Name' -Sort
            $of = Join-XmlValues $Node 'Memberof' 'Name' -Sort
            if ($m) { $parts += "members: $m" }
            if ($of) { $parts += "member of: $of" }
            [ordered]@{ name = "Restricted groups > $group"; value = $(if ($parts.Count) { $parts -join '; ' } else { '(no members)' }); list = $true }
            return
        }
        'SystemServices' {
            [ordered]@{ name = 'System services > ' + (Get-XmlText $Node 'Name'); value = "$(Get-XmlText $Node 'StartupMode')" }
            return
        }
        'Script' {
            $type = Get-XmlText $Node 'Type'
            $cmd = Get-XmlText $Node 'Command'
            $params = Get-XmlText $Node 'Parameters'
            [ordered]@{ name = "$type script > $cmd"; value = $(if ($params) { "parameters: $params" } else { 'no parameters' }) }
            return
        }
    }

    # Group Policy Preferences: every element below this node that has a <Properties> child.
    $gpp = New-Object System.Collections.Generic.List[object]
    $find = {
        param($n)
        if (Get-XmlChild $n 'Properties') { $gpp.Add($n); return }
        foreach ($c in @(Get-XmlChildren $n)) { & $find $c }
    }
    & $find $Node
    if ($gpp.Count -gt 0) {
        foreach ($item in $gpp) { ConvertFrom-GppItem $item }
        return
    }

    # Anything else: one generic entry.
    $label = Get-XmlText $Node 'Name'
    if (-not $label) { $label = Get-XmlAttr $Node 'name' }
    [ordered]@{ name = $(if ($label) { "$ln > $label" } else { $ln }); value = (Get-LeafPairs $Node -Skip $label) }
}

function Add-SettingKeys {
    # Stable key per setting (side|area|name, numbered when a name repeats), used to diff runs.
    param($Settings)
    $seen = @{}
    foreach ($s in $Settings) {
        $k = '{0}|{1}|{2}' -f $s.side, $s.area, $s.name
        $lower = $k.ToLowerInvariant()
        if ($seen.ContainsKey($lower)) { $seen[$lower]++; $k = '{0} #{1}' -f $k, $seen[$lower] } else { $seen[$lower] = 1 }
        $s.key = $k
    }
}

function ConvertFrom-GpoReportXml {
    <#
        Turns the XML of Get-GPOReport into a flat list of settings:
        key, side (Computer/User), area (Administrative Templates, Security Settings, Preferences: Drive Maps ...),
        name and value, plus flag = 'cpassword' for Preferences items with a stored password.
    #>
    param([string]$Xml)
    if ([string]::IsNullOrWhiteSpace($Xml)) { return , @() }
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml(($Xml -replace '^\s*<\?xml[^>]*\?>', ''))
    $settings = New-Object System.Collections.Generic.List[object]
    foreach ($side in 'Computer', 'User') {
        $sideNode = Get-XmlChild $doc.DocumentElement $side
        foreach ($ext in @(Get-XmlChildren $sideNode 'ExtensionData')) {
            $extName = Get-XmlText $ext 'Name'
            $extNode = Get-XmlChild $ext 'Extension'
            if ($null -eq $extNode) { continue }
            $area = if ($script:AreaNames.ContainsKey("$extName")) { $script:AreaNames["$extName"] } elseif ($extName) { $extName } else { 'Other' }
            foreach ($node in @(Get-XmlChildren $extNode)) {
                foreach ($item in @(ConvertFrom-SettingNode $node)) {
                    if ($null -eq $item -or -not $item.name) { continue }
                    $itemArea = if ($item.Contains('gpp') -and $item.gpp) { "Preferences: $area" } else { $area }
                    $isList = $item.Contains('list') -and $item.list
                    $s = [ordered]@{
                        key   = $null
                        side  = $side
                        area  = $itemArea
                        name  = (Limit-Text $item.name 300)
                        value = (Limit-Text $item.value $(if ($isList) { 8000 } else { 600 }))
                    }
                    if ($isList) { $s.list = $true }
                    if ($item.Contains('flag') -and $item.flag) { $s.flag = $item.flag }
                    $settings.Add($s)
                }
            }
        }
    }
    Add-SettingKeys $settings
    return , $settings.ToArray()
}

function Get-StoredSettings {
    # Settings of a GPO from the data folder: settings.json, or parsed from report.xml (older versions).
    param([string]$GpoDir)
    $json = Join-Path $GpoDir 'settings.json'
    if (Test-Path -LiteralPath $json) { return , (Read-JsonArray $json) }
    $xml = Join-Path $GpoDir 'report.xml'
    if (Test-Path -LiteralPath $xml) {
        try { return , (ConvertFrom-GpoReportXml ([IO.File]::ReadAllText($xml, $script:Utf8NoBom))) }
        catch { Write-Log "Could not read settings from ${xml}: $($_.Exception.Message)" 'WARN' }
    }
    return , @()
}

function Compare-GpoSettings {
    # Returns added / removed / modified settings between two lists (matched by key).
    param($Old, $New)
    $o = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $n = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($s in (Get-Items $Old)) { if ($s.key) { $o[[string]$s.key] = $s } }
    foreach ($s in (Get-Items $New)) { if ($s.key) { $n[[string]$s.key] = $s } }
    $changes = New-Object System.Collections.Generic.List[object]
    foreach ($s in (Get-Items $New)) {
        $k = [string]$s.key
        if (-not $k) { continue }
        if (-not $o.ContainsKey($k)) {
            $changes.Add([ordered]@{ change = 'added'; side = $s.side; area = $s.area; name = $s.name; old = $null; new = $s.value })
        }
        elseif ($s.list -or $o[$k].list) {
            # Member lists: the order means nothing, only who was added or removed.
            $oldItems = Get-ListItems "$($o[$k].value)"
            $newItems = Get-ListItems "$($s.value)"
            $oldSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $newSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($i in $oldItems) { [void]$oldSet.Add($i) }
            foreach ($i in $newItems) { [void]$newSet.Add($i) }
            $added = @($newItems | Where-Object { -not $oldSet.Contains($_) })
            $removed = @($oldItems | Where-Object { -not $newSet.Contains($_) })
            if ($added.Count -or $removed.Count) {
                $changes.Add([ordered]@{ change = 'modified'; side = $s.side; area = $s.area; name = $s.name; old = $o[$k].value; new = $s.value
                        added = $added; removed = $removed })
            }
        }
        elseif ("$($o[$k].value)" -cne "$($s.value)") {
            $changes.Add([ordered]@{ change = 'modified'; side = $s.side; area = $s.area; name = $s.name; old = $o[$k].value; new = $s.value })
        }
    }
    foreach ($s in (Get-Items $Old)) {
        $k = [string]$s.key
        if ($k -and -not $n.ContainsKey($k)) {
            $changes.Add([ordered]@{ change = 'removed'; side = $s.side; area = $s.area; name = $s.name; old = $s.value; new = $null })
        }
    }
    return , $changes.ToArray()
}

function Format-ListDelta {
    # '+ CONTOSO\a, + CONTOSO\b, - CONTOSO\c' for a changed member list, '' otherwise.
    param($Change)
    $parts = @(@((Get-Items $Change.added) | ForEach-Object { "+ $_" }) + @((Get-Items $Change.removed) | ForEach-Object { "- $_" }))
    return ($parts -join ', ')
}

function Format-SettingChange {
    param($Change, [int]$Max = 80)
    $shortName = ($Change.name -split ' > ')[-1]
    switch ($Change.change) {
        'added' { return "added $shortName ($(Limit-Text $Change.new $Max))" }
        'removed' { return "removed $shortName" }
        default {
            $delta = Format-ListDelta $Change
            if ($delta) { return "${shortName}: $(Limit-Text $delta $Max)" }
            return "${shortName}: '$(Limit-Text $Change.old $Max)' -> '$(Limit-Text $Change.new $Max)'"
        }
    }
}

function Add-SettingChanges {
    # Attaches setting-level changes to the SettingsChanged events (creates one if the version did not move).
    param($Events, [hashtable]$Diffs, [hashtable]$Gpos, [string]$RunIso)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($e in (Get-Items $Events)) { $list.Add($e) }
    foreach ($id in @($Diffs.Keys | Sort-Object)) {
        $changes = Get-Items $Diffs[$id]
        if ($changes.Count -eq 0) { continue }
        $ev = $null
        foreach ($e in $list) { if ($e.gpoId -eq $id -and $e.type -eq 'SettingsChanged') { $ev = $e; break } }
        if ($null -eq $ev) {
            $g = $Gpos[$id]
            $time = if ($g -and $g.modified) { $g.modified } else { $RunIso }
            $ev = New-ActivityEntry 'SettingsChanged' 'Settings changed' $time $id $(if ($g) { $g.name } else { $null })
            $list.Add($ev)
        }
        $ev.changes = $changes
        if ($changes.Count -le 2) {
            $summary = (@($changes | ForEach-Object { Format-SettingChange $_ }) -join '; ')
        }
        else {
            $counts = @()
            foreach ($kind in 'added', 'modified', 'removed') {
                $c = @($changes | Where-Object { $_.change -eq $kind }).Count
                if ($c) { $counts += "$c $kind" }
            }
            $summary = '{0} settings ({1})' -f $changes.Count, ($counts -join ', ')
        }
        $ev.detail = "$($ev.detail). $summary"
    }
    return , $list.ToArray()
}

#endregion

#region Comparison and health -------------------------------------------------

function New-ActivityEntry {
    param(
        [string]$Type, [string]$Detail, $Time,
        [string]$GpoId = $null, [string]$GpoName = $null,
        [string]$Target = $null, [string]$TargetDn = $null
    )
    # PowerShell 7 turns ISO dates from JSON into DateTime objects; always store ISO text.
    if ($Time -is [datetime]) { $Time = $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    [ordered]@{
        time     = [string]$Time
        type     = $Type
        gpoId    = $GpoId
        gpoName  = $GpoName
        target   = $Target
        targetDn = $TargetDn
        detail   = $Detail
        changes  = @()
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
    param([hashtable]$CurGpos, $Soms, [hashtable]$Settings = @{})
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
        if ($Settings.ContainsKey($g.id)) {
            $secrets = @((Get-Items $Settings[$g.id]) | Where-Object { $_.flag -eq 'cpassword' })
            if ($secrets.Count) {
                & $add 'warning' $g ('Contains {0} Group Policy Preferences password(s) (cpassword): every domain user can read and decrypt them (MS14-025)' -f $secrets.Count)
            }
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
        $detail = "$($e.detail)"
        $n = (Get-Items $e.changes).Count
        if ($n) {
            # The setting lines follow below, so keep only the first sentence here.
            $i = $detail.IndexOf('. ')
            if ($i -gt 0) { $detail = $detail.Substring(0, $i) }
            $detail += $(if ($n -eq 1) { ', 1 setting' } else { ", $n settings" })
        }
        return "$subject$detail$who"
    }
    $settingLines = {
        param($e, [string]$Indent)
        $out = @()
        $changes = Get-Items $e.changes
        foreach ($c in @($changes | Select-Object -First 25)) {
            $mark = switch ($c.change) { 'added' { '+' } 'removed' { '-' } default { '~' } }
            $txt = switch ($c.change) {
                'added' { "$($c.name) = $(Limit-Text $c.new 120)" }
                'removed' { "$($c.name) (was $(Limit-Text $c.old 120))" }
                default {
                    $delta = Format-ListDelta $c
                    if ($delta) { "$($c.name): $(Limit-Text $delta 400)" } else { "$($c.name): $(Limit-Text $c.old 120) -> $(Limit-Text $c.new 120)" }
                }
            }
            $out += "$Indent$mark [$($c.side)] $($c.area) > $txt"
        }
        if ($changes.Count -gt 25) { $out += "$Indent... and $($changes.Count - 25) more settings" }
        return , $out
    }
    if ($list.Count -eq 1) {
        $lines = & $settingLines $list[0] ''
        if ($lines.Count -eq 0) { return (& $line $list[0]) }
        return ((& $line $list[0]) + "`n`n" + ($lines -join "`n"))
    }
    $gpoNames = @($list | ForEach-Object { $_.gpoName } | Where-Object { $_ -and $_ -notlike '{*' } | Sort-Object -Unique)
    $others = @($list | Where-Object { -not $_.gpoName -or $_.gpoName -like '{*' } | ForEach-Object { $_.target } | Where-Object { $_ } | Sort-Object -Unique)
    $names = @($gpoNames + @($others | Where-Object { $gpoNames -notcontains $_ }))
    $subject = 'GPO backup: {0} changes ({1})' -f $list.Count, (($names | Select-Object -First 4) -join ', ')
    if ($names.Count -gt 4) { $subject = $subject.TrimEnd(')') + ', ...)' }
    $body = @()
    foreach ($e in @($list | Select-Object -First 100)) {
        $body += '- ' + (& $line $e)
        $body += & $settingLines $e '    '
    }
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
    [void]$sb.AppendLine('Each GPO lives in `gpos/<GUID>/`: `gpo.json` (metadata, links, permissions), `settings.json` (readable settings), `report.xml` (full settings report) and `backup/` (native Backup-GPO backup).')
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
    # Trust the data folder even when another account created it (e.g. a manual run as admin, then the task
    # as SYSTEM or gMSA). Otherwise Git stops with "dubious ownership" / "not in a git directory".
    # Only for this call and only this folder; nothing is written to any Git config.
    $trusted = ($script:DataPath.TrimEnd('\', '/') -replace '\\', '/')
    if ($trusted.StartsWith('//')) { $trusted = '%(prefix)/' + $trusted }   # UNC path
    $gitArgs = @('-C', $script:DataPath, '-c', "safe.directory=$trusted") + $args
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

#region Scope -----------------------------------------------------------------

function ConvertTo-ScopeRules {
    # Scope = @{ OUs = @('OU=Clients,DC=contoso,DC=local', @{ Path = 'contoso.local/Servers'; IncludeSubOUs = $false }); IncludeSubOUs = $true }
    # Each entry: a distinguished name or the path the report shows (contoso.local/Clients/Laptops).
    param($ScopeCfg)
    $defaultSub = [bool](Get-Setting $ScopeCfg 'IncludeSubOUs' $true)
    $rules = New-Object System.Collections.Generic.List[object]
    foreach ($entry in (Get-Items (Get-Setting $ScopeCfg 'OUs' @()))) {
        $text = $entry
        $sub = $defaultSub
        if ($entry -is [System.Collections.IDictionary]) {
            $text = Get-Setting $entry 'Path' ''
            if ($entry.Contains('IncludeSubOUs')) { $sub = [bool]$entry['IncludeSubOUs'] }
        }
        $text = "$text".Trim()
        if (-not $text) { continue }
        $isDn = $text -match '^(OU|DC|CN)\s*='
        $value = if ($isDn) { ($text -replace '(?<!\\),\s+', ',') -replace '\s*=\s*', '=' } else { $text.Trim('/') }
        $rules.Add([ordered]@{ text = $text; value = $value; isDn = $isDn; sub = $sub })
    }
    return , $rules.ToArray()
}

function Test-SomInScope {
    param($Som, $Rule)
    if ($Rule.isDn) {
        $dn = [string]$Som.dn
        if ($dn -eq $Rule.value) { return $true }
        return [bool]($Rule.sub -and $dn.EndsWith(',' + $Rule.value, [StringComparison]::OrdinalIgnoreCase))
    }
    $path = [string]$Som.path
    if ($path -eq $Rule.value) { return $true }
    return [bool]($Rule.sub -and $path.StartsWith($Rule.value + '/', [StringComparison]::OrdinalIgnoreCase))
}

function Select-ScopedSoms {
    # Returns @{ ids; soms; unmatched }:
    #   ids       GUIDs of the GPOs linked at the configured OUs (and below, if IncludeSubOUs)
    #   soms      those OUs with all their links, plus every other location that links one of these GPOs
    #             (only with those links), so the report shows everywhere an in-scope GPO is linked
    #   unmatched rules with no linked GPO at or below them (probably a typo)
    param($Soms, $Rules)
    $ids = @{}
    $matched = @{}
    $inScope = @{}
    foreach ($s in (Get-Items $Soms)) {
        foreach ($r in $Rules) {
            if (-not (Test-SomInScope -Som $s -Rule $r)) { continue }
            $inScope[[string]$s.dn] = $true
            foreach ($l in (Get-Items $s.links)) {
                if ($l.gpoId) { $ids[[string]$l.gpoId] = $true; $matched[$r.text] = $true }
            }
        }
    }
    $kept = New-Object System.Collections.Generic.List[object]
    foreach ($s in (Get-Items $Soms)) {
        if ($inScope.ContainsKey([string]$s.dn)) { $kept.Add($s); continue }
        $links = @((Get-Items $s.links) | Where-Object { $_.gpoId -and $ids.ContainsKey([string]$_.gpoId) })
        if ($links.Count -eq 0) { continue }
        $kept.Add([ordered]@{ dn = $s.dn; path = $s.path; type = $s.type; blockInheritance = $s.blockInheritance; changed = $s.changed; links = $links })
    }
    return @{ ids = $ids; soms = $kept.ToArray(); unmatched = @($Rules | Where-Object { -not $matched.ContainsKey($_.text) }) }
}

function Resolve-PreviousGpos {
    # Sorts the GPOs of the previous run:
    #   still there       -> compared as usual ("tracked again" if it was out of scope)
    #   exists, not in scope -> marked outOfScope once, folder kept, no longer compared or shown
    #   gone              -> compared as it was (so the comparison reports the deletion), then marked deleted
    # Returns @{ prev = records for Compare-GpoState; events = scope events; deleted = records to keep in the report }
    param([hashtable]$PrevGpos, [hashtable]$CurGpos, [hashtable]$LiveIds, [string]$GposDir, [string]$RunIso)
    $prev = @{}
    $events = New-Object System.Collections.Generic.List[object]
    $deleted = New-Object System.Collections.Generic.List[object]
    foreach ($id in @($PrevGpos.Keys | Sort-Object)) {
        $p = $PrevGpos[$id]
        if ($CurGpos.ContainsKey($id)) {
            if ($p.outOfScope) {
                $events.Add((New-ActivityEntry 'GpoInScope' 'Tracked again: linked to the configured OUs' $RunIso $id $CurGpos[$id].name))
            }
            $prev[$id] = $p
            continue
        }
        if ($LiveIds.ContainsKey($id)) {
            if (-not $p.outOfScope) {
                $p | Add-Member -NotePropertyName outOfScope -NotePropertyValue $true -Force
                Write-JsonFile -Path (Join-Path (Join-Path $GposDir $id) 'gpo.json') -Object $p
                Write-Log "GPO '$($p.name)' is no longer linked to the configured OUs: its folder is kept but no longer updated"
                $events.Add((New-ActivityEntry 'GpoOutOfScope' 'No longer tracked: not linked to the configured OUs anymore (last backup kept)' $RunIso $id $p.name))
            }
            continue
        }
        # Unchanged copy, so the comparison still sees it as existing and reports the deletion.
        if ($p -is [System.Collections.IDictionary]) { $copy = [ordered]@{}; foreach ($k in $p.Keys) { $copy[$k] = $p[$k] }; $prev[$id] = $copy }
        else { $prev[$id] = ($p | Select-Object *) }
        if (-not $p.deleted) {
            $p.deleted = $true
            $p.deletedDetected = $RunIso
            $p.links = @()
            Write-JsonFile -Path (Join-Path (Join-Path $GposDir $id) 'gpo.json') -Object $p
            Write-Log "GPO '$($p.name)' ($id) no longer exists, marked as deleted"
        }
        $deleted.Add($p)
    }
    return @{ prev = $prev; events = $events.ToArray(); deleted = $deleted.ToArray() }
}

function Format-ScopeText {
    param($Rules)
    $list = Get-Items $Rules
    if ($list.Count -eq 0) { return '' }
    return (@($list | ForEach-Object { $_.value + $(if ($_.sub) { ' (with sub-OUs)' } else { ' (only this OU)' }) }) -join '; ')
}

function Resolve-ScopeEvents {
    # GPOs that existed before but are new to the backup are "now tracked", not "created".
    # When the scope itself changed, one summary replaces the flood of in/out-of-scope and link events.
    param($Events, $ScopeEvents, [bool]$ScopeChanged, [string]$ScopeText, [string]$LastRun, [string]$RunIso)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($e in (Get-Items $ScopeEvents)) { $list.Add($e) }
    foreach ($e in (Get-Items $Events)) {
        if ($e.type -eq 'GpoCreated' -and $LastRun -and "$($e.time)" -lt $LastRun) {
            $why = if ($ScopeText) { 'linked to the configured OUs' } else { 'not in scope or not readable before' }
            $e.type = 'GpoInScope'
            $e.detail = "Now tracked: existing GPO (created $("$($e.time)".Substring(0, 10))), $why"
            $e.time = $RunIso
        }
        $list.Add($e)
    }
    if (-not $ScopeChanged) { return , $list.ToArray() }
    $in = @($list | Where-Object { $_.type -eq 'GpoInScope' }).Count
    $out = @($list | Where-Object { $_.type -eq 'GpoOutOfScope' }).Count
    $rest = @($list | Where-Object { $_.type -notmatch '^(GpoInScope|GpoOutOfScope|Link|Inheritance)' })
    $to = if ($ScopeText) { "only GPOs linked to $ScopeText" } else { 'all GPOs' }
    $summary = New-ActivityEntry 'ScopeChanged' ("Scope changed: $to. $in GPOs now tracked, $out no longer tracked. Link changes are compared again from the next run on.") $RunIso
    return , @(@($summary) + $rest)
}

#endregion

#region Backup ----------------------------------------------------------------

function Update-GpoBackup {
    # Writes a new Backup-GPO backup to backup.new and only replaces the old backup when that worked.
    # A failed backup (e.g. damaged SYSVOL files) keeps the previous one. Returns $true on success.
    param($Guid, [string]$GpoDir, [string]$Comment, [hashtable]$GpParams = @{})
    $backupDir = Join-Path $GpoDir 'backup'
    $newDir = Join-Path $GpoDir 'backup.new'
    $oldDir = Join-Path $GpoDir 'backup.old'
    foreach ($d in $newDir, $oldDir) {
        if (Test-Path -LiteralPath $d) {
            # Left over from an interrupted run: if backup itself is missing, the old copy is the best we have.
            if ($d -eq $oldDir -and -not (Test-Path -LiteralPath $backupDir)) { Rename-Item -LiteralPath $oldDir -NewName 'backup' }
            else { Remove-Item -LiteralPath $d -Recurse -Force }
        }
    }
    try {
        New-Item -ItemType Directory -Path $newDir -Force | Out-Null
        Backup-GPO -Guid $Guid -Path $newDir -Comment $Comment @GpParams | Out-Null
        if (@(Get-ChildItem -LiteralPath $newDir -Directory).Count -eq 0) { throw 'Backup-GPO wrote no backup' }
    }
    catch {
        Remove-Item -LiteralPath $newDir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    if (Test-Path -LiteralPath $backupDir) { Rename-Item -LiteralPath $backupDir -NewName 'backup.old' }
    Rename-Item -LiteralPath $newDir -NewName 'backup'
    if (Test-Path -LiteralPath $oldDir) { Remove-Item -LiteralPath $oldDir -Recurse -Force }
    return $true
}

function Get-GitBackupVersions {
    # Every commit that changed a GPO's backup folder, newest first: id -> list of { commit, date, subject }.
    param([int]$MaxCommits = 2000, [int]$MaxPerGpo = 25)
    $result = @{}
    $log = Invoke-Git log -n $MaxCommits --format=@@%h%x09%cI%x09%s --name-only -- gpos
    if ($log.Code -ne 0) { return $result }
    $commit = $null
    $seen = @{}
    foreach ($line in ($log.Output -split "`n")) {
        if ($line.StartsWith('@@')) {
            $parts = $line.Substring(2).Split("`t", 3)
            $commit = [ordered]@{ commit = $parts[0]; date = $(if ($parts.Count -gt 1) { $parts[1] }); subject = $(if ($parts.Count -gt 2) { $parts[2] } else { '' }) }
            $seen = @{}
            continue
        }
        if ($null -eq $commit -or $line -notmatch '^gpos/([0-9a-f-]{36})/backup/') { continue }
        $id = $Matches[1]
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        if (-not $result.ContainsKey($id)) { $result[$id] = New-Object System.Collections.Generic.List[object] }
        if ($result[$id].Count -lt $MaxPerGpo) { $result[$id].Add($commit) }
    }
    return $result
}

#endregion

#region Mail ------------------------------------------------------------------

function ConvertTo-HtmlText {
    param($Text)
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function Format-EventType {
    # SettingsChanged -> Settings changed, GpoCreated -> GPO created
    param([string]$Type)
    $words = @(($Type -creplace '([a-z])([A-Z])', '$1 $2') -split ' ')
    for ($i = 1; $i -lt $words.Count; $i++) { $words[$i] = $words[$i].ToLowerInvariant() }
    $t = ($words -join ' ') -replace '^Gpo\b', 'GPO' -replace '^Wmi\b', 'WMI' -replace '\bwmi\b', 'WMI'
    return $t
}

function New-MailContent {
    # Builds subject and HTML body of the change mail. Returns @{ subject; html }.
    param(
        $Events, [string]$DomainDns, [string]$RunIso, [string]$ComputerName,
        [string]$ReportUrl = '', [string]$SubjectPrefix = '[GPO]'
    )
    $list = Get-Items $Events
    $first = (New-CommitMessage -Events $list -IsFirstRun $false -GpoCount 0).Split("`n")[0]
    $first = $first -replace '^GPO backup: ', ''
    $subject = (Limit-Text ("$SubjectPrefix $first").Trim() 250)

    $runLocal = ''
    if ($RunIso) {
        $runLocal = [datetime]::Parse($RunIso, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
    }
    $muted = 'color:#57606a'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html><body style="margin:0;padding:16px;background:#ffffff">')
    [void]$sb.Append('<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:1.45;color:#1f2328;max-width:900px">')
    $title = if ($list.Count -eq 1) { '1 GPO change' } else { "$($list.Count) GPO changes" }
    if ($DomainDns) { $title += " in $DomainDns" }
    [void]$sb.Append("<h2 style=`"margin:0 0 2px;font-size:18px`">$(ConvertTo-HtmlText $title)</h2>")
    [void]$sb.Append("<p style=`"margin:0 0 16px;$muted`">Detected $(ConvertTo-HtmlText $runLocal) on $(ConvertTo-HtmlText $ComputerName)</p>")

    foreach ($e in @($list | Select-Object -First 100)) {
        $color = switch -Regex ($e.type) {
            'Deleted|Removed' { '#cf222e'; break }
            'Created|Added|Restored' { '#1a7f37'; break }
            default { '#0969da' }
        }
        $name = if ($e.gpoName) { $e.gpoName } else { $e.target }
        $detail = "$($e.detail)"
        $changes = Get-Items $e.changes
        if ($changes.Count) {
            $i = $detail.IndexOf('. ')
            if ($i -gt 0) { $detail = $detail.Substring(0, $i) }
        }
        [void]$sb.Append('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #d0d7de;border-radius:6px;margin:0 0 12px;border-collapse:separate"><tr><td style="padding:10px 14px">')
        [void]$sb.Append("<span style=`"display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;color:#ffffff;background:$color`">$(ConvertTo-HtmlText (Format-EventType $e.type))</span> ")
        [void]$sb.Append("<b>$(ConvertTo-HtmlText $name)</b>")
        if ($e.gpoName -and $e.target -and $e.target -ne $e.gpoName) {
            [void]$sb.Append(" <span style=`"$muted`">on $(ConvertTo-HtmlText $e.target)</span>")
        }
        [void]$sb.Append("<div style=`"margin-top:4px`">$(ConvertTo-HtmlText $detail)</div>")
        $by = Get-Items $e.by
        if ($by.Count) { [void]$sb.Append("<div style=`"font-size:12px;$muted`">by $(ConvertTo-HtmlText ($by -join ', '))</div>") }
        if ($changes.Count) {
            [void]$sb.Append('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:8px;border-collapse:collapse;font-size:13px">')
            foreach ($c in @($changes | Select-Object -First 25)) {
                $mark, $markColor = switch ($c.change) {
                    'added' { '+', '#1a7f37' }
                    'removed' { '&minus;', '#cf222e' }
                    default { '~', '#9a6700' }
                }
                $old = "<span style=`"color:#cf222e;text-decoration:line-through`">$(ConvertTo-HtmlText (Limit-Text $c.old 300))</span>"
                $new = "<span style=`"color:#1a7f37`">$(ConvertTo-HtmlText (Limit-Text $c.new 300))</span>"
                $value = switch ($c.change) {
                    'added' { $new }
                    'removed' { $old }
                    default {
                        if ((Get-Items $c.added).Count -or (Get-Items $c.removed).Count) {
                            # Member list: only who was added or removed, not both full lists.
                            $lines = @((Get-Items $c.added) | ForEach-Object { "<span style=`"color:#1a7f37`">+ $(ConvertTo-HtmlText $_)</span>" }) +
                            @((Get-Items $c.removed) | ForEach-Object { "<span style=`"color:#cf222e`">&minus; $(ConvertTo-HtmlText $_)</span>" })
                            $lines -join '<br>'
                        }
                        else { "$old &rarr; $new" }
                    }
                }
                [void]$sb.Append('<tr><td style="border-top:1px solid #eaeef2;padding:4px 8px 4px 0;width:14px;vertical-align:top;font-weight:bold;color:' + $markColor + '">' + $mark + '</td>')
                [void]$sb.Append("<td style=`"border-top:1px solid #eaeef2;padding:4px 0`"><span style=`"$muted`">$(ConvertTo-HtmlText "$($c.side) > $($c.area) >")</span> $(ConvertTo-HtmlText $c.name)<br>$value</td></tr>")
            }
            if ($changes.Count -gt 25) {
                [void]$sb.Append("<tr><td></td><td style=`"border-top:1px solid #eaeef2;padding:4px 0;$muted`">... and $($changes.Count - 25) more settings (see the report)</td></tr>")
            }
            [void]$sb.Append('</table>')
        }
        [void]$sb.Append('</td></tr></table>')
    }
    if ($list.Count -gt 100) {
        [void]$sb.Append("<p style=`"$muted`">... and $($list.Count - 100) more changes (see the report)</p>")
    }
    if ($ReportUrl) {
        $u = ConvertTo-HtmlText $ReportUrl
        [void]$sb.Append("<p style=`"margin:16px 0 4px`"><a href=`"$u`" style=`"color:#0969da`">Open the report</a></p>")
    }
    [void]$sb.Append("<p style=`"margin:12px 0 0;font-size:12px;$muted`">Sent by GpoBackup $script:ScriptVersion on $(ConvertTo-HtmlText $ComputerName)</p>")
    [void]$sb.Append('</div></body></html>')
    return @{ subject = $subject; html = $sb.ToString() }
}

function Send-GpoMail {
    # Sends an HTML mail with the settings of the Mail section in config.psd1.
    param($MailCfg, [string]$Subject, [string]$Html)
    $smtpServer = Get-Setting $MailCfg 'SmtpServer' ''
    $pickup = Get-Setting $MailCfg 'PickupDirectory' ''   # tests only: write .eml files instead of sending
    $from = Get-Setting $MailCfg 'From' ''
    $to = @((Get-Items (Get-Setting $MailCfg 'To' @())) | ForEach-Object { "$_" -split '[;,]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $from) { throw 'Mail: From is not set' }
    if ($to.Count -eq 0) { throw 'Mail: To is empty' }
    if (-not $smtpServer -and -not $pickup) { throw 'Mail: SmtpServer is not set' }

    $msg = New-Object System.Net.Mail.MailMessage
    $client = $null
    try {
        $msg.From = New-Object System.Net.Mail.MailAddress($from)
        foreach ($r in $to) { $msg.To.Add((New-Object System.Net.Mail.MailAddress($r))) }
        $msg.Subject = $Subject
        $msg.SubjectEncoding = [Text.Encoding]::UTF8
        $msg.Body = $Html
        $msg.BodyEncoding = [Text.Encoding]::UTF8
        $msg.IsBodyHtml = $true

        if ($pickup) {
            $client = New-Object System.Net.Mail.SmtpClient('localhost')
            $client.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::SpecifiedPickupDirectory
            $client.PickupDirectoryLocation = $pickup
        }
        else {
            $client = New-Object System.Net.Mail.SmtpClient($smtpServer, [int](Get-Setting $MailCfg 'Port' 25))
            $client.Timeout = 60000
            if ([bool](Get-Setting $MailCfg 'UseSsl' $false)) {
                $client.EnableSsl = $true
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            }
            $user = Get-Setting $MailCfg 'UserName' ''
            if ($user) {
                $pwFile = Get-Setting $MailCfg 'PasswordFile' ''
                if (-not $pwFile -or -not (Test-Path -LiteralPath $pwFile)) { throw "Mail: PasswordFile not found: $pwFile" }
                $pw = ([IO.File]::ReadAllText($pwFile)).Trim()
                $client.Credentials = New-Object System.Net.NetworkCredential($user, $pw)
            }
            else { $client.UseDefaultCredentials = $false }
        }
        $client.Send($msg)
    }
    finally {
        $msg.Dispose()
        if ($client -and $client -is [IDisposable]) { $client.Dispose() }
    }
}

function Send-FailureMail {
    # Best effort: tells the recipients that a run failed. Never throws.
    param($MailCfg, [string]$ErrorText)
    try {
        if (-not $MailCfg -or -not [bool](Get-Setting $MailCfg 'Enabled' $false)) { return }
        if (-not [bool](Get-Setting $MailCfg 'OnFailure' $true)) { return }
        $prefix = Get-Setting $MailCfg 'SubjectPrefix' '[GPO]'
        $html = '<!DOCTYPE html><html><body style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2328">' +
        "<h2 style=`"margin:0 0 8px;font-size:18px;color:#cf222e`">GPO backup failed on $(ConvertTo-HtmlText $env:COMPUTERNAME)</h2>" +
        "<p style=`"margin:0 0 8px`">$(ConvertTo-HtmlText $ErrorText)</p>" +
        "<p style=`"margin:0;font-size:12px;color:#57606a`">Log: $(ConvertTo-HtmlText $script:LogFile)<br>GpoBackup $script:ScriptVersion</p></body></html>"
        Send-GpoMail -MailCfg $MailCfg -Subject "$prefix Backup failed on $env:COMPUTERNAME" -Html $html
        Write-Log 'Failure mail sent'
    }
    catch { Write-Log "Failure mail could not be sent: $($_.Exception.Message)" 'WARN' }
}

function Send-TestMail {
    param([string]$ConfigPath)
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config file not found: $ConfigPath" }
    $config = Import-PowerShellDataFile -LiteralPath $ConfigPath
    $mailCfg = Get-Setting $config 'Mail' @{}
    $prefix = Get-Setting $mailCfg 'SubjectPrefix' '[GPO]'
    $sample = New-ActivityEntry 'SettingsChanged' 'Settings changed: computer settings v4 -> v5' (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') 'test' 'Example GPO'
    $sample.changes = @([ordered]@{ change = 'modified'; side = 'Computer'; area = 'Administrative Templates'; name = 'Example setting'; old = 'Disabled'; new = 'Enabled' })
    $content = New-MailContent -Events @($sample) -DomainDns 'test' -RunIso $sample.time -ComputerName $env:COMPUTERNAME `
        -ReportUrl (Get-Setting $mailCfg 'ReportUrl' '') -SubjectPrefix $prefix
    $html = $content.html -replace '<h2 ', '<p style="margin:0 0 12px;padding:8px 12px;background:#ddf4ff;border-radius:6px">Test mail from GpoBackup. Change mails will look like this:</p><h2 '
    Send-GpoMail -MailCfg $mailCfg -Subject "$prefix Test mail from GpoBackup" -Html $html
    Write-Host "Test mail sent to $((Get-Items (Get-Setting $mailCfg 'To' @())) -join ', ')"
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
    $mailCfg = Get-Setting $config 'Mail' @{}
    $mailEnabled = [bool](Get-Setting $mailCfg 'Enabled' $false)
    $script:MailCfg = $mailCfg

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
    if ($liveGpos.Count -gt 0 -and $null -eq $liveGpos[0].User.DSVersion) {
        throw 'The GroupPolicy module returned incomplete objects (no version numbers). Run the script with Windows PowerShell 5.1 (powershell.exe), not through a compatibility or remoting session.'
    }
    $liveIds = @{}
    foreach ($g in $liveGpos) { $liveIds[$g.Id.ToString().ToLowerInvariant()] = $true }
    $scopeRules = ConvertTo-ScopeRules (Get-Setting $config 'Scope' @{})
    $scopeText = Format-ScopeText $scopeRules
    if ($scopeRules.Count -gt 0) {
        $scoped = Select-ScopedSoms -Soms $soms -Rules $scopeRules
        foreach ($r in $scoped.unmatched) { Write-Log "Scope: no GPO is linked at or below '$($r.text)'. Check the OU in config.psd1." 'WARN' }
        $liveGpos = @($liveGpos | Where-Object { $scoped.ids.ContainsKey($_.Id.ToString().ToLowerInvariant()) })
        $soms = $scoped.soms
        $prevSoms = (Select-ScopedSoms -Soms $prevSoms -Rules $scopeRules).soms
        Write-Log "Scope: $($liveGpos.Count) GPOs linked to $scopeText"
    }
    $lastRunIso = if ($state -and $state.lastRun) { ConvertTo-IsoDate $state.lastRun } else { '' }
    $scopeChanged = (-not $isFirstRun) -and ("$(if ($state) { $state.scope })" -ne $scopeText)
    $current = @{}
    $settingsById = @{}
    $settingDiffs = @{}
    $backedUp = 0
    $changedCount = 0
    $gpoIndex = 0
    $loopTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $lastProgress = 0
    if ($isFirstRun -and $liveGpos.Count -gt 0) {
        Write-Log 'First run: reading reports and backups of every GPO, this takes a few seconds per GPO'
    }
    foreach ($g in $liveGpos) {
        $gpoIndex++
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

        if ($changed) {
            $changedCount++
            Write-Log ("({0}/{1}) {2}: reading report and backup" -f $gpoIndex, $liveGpos.Count, $g.DisplayName)
            $lastProgress = $loopTimer.Elapsed.TotalSeconds
        }
        elseif ($loopTimer.Elapsed.TotalSeconds - $lastProgress -ge 30) {
            Write-Log ("({0}/{1}) checking GPOs" -f $gpoIndex, $liveGpos.Count)
            $lastProgress = $loopTimer.Elapsed.TotalSeconds
        }

        Write-JsonFile -Path (Join-Path $gpoDir 'gpo.json') -Object $rec

        # Settings report (links and read time stripped, so it only changes when the GPO changes)
        $xmlFile = Join-Path $gpoDir 'report.xml'
        $settingsFile = Join-Path $gpoDir 'settings.json'
        $oldSettings = $null
        if ($changed -and $null -ne $prev) { $oldSettings = Get-StoredSettings -GpoDir $gpoDir }
        $newXml = $null
        if ($changed -or -not (Test-Path -LiteralPath $xmlFile)) {
            try {
                $xml = [string](Get-GPOReport -Guid $g.Id -ReportType Xml @gpParams)
                $xml = $xml -replace '<ReadTime>[^<]*</ReadTime>\s*', ''
                $xml = $xml -replace '(?s)\s*<LinksTo>.*?</LinksTo>', ''
                $xml = $xml -replace 'encoding="utf-16"', 'encoding="utf-8"'
                $newXml = ($xml -replace "`r`n", "`n").TrimEnd() + "`n"
                Write-TextFile -Path $xmlFile -Text $newXml
            }
            catch { Write-Log "Settings report of '$($g.DisplayName)' failed: $($_.Exception.Message)" 'WARN' }
        }

        # Readable settings list (settings.json) and what changed since the last run
        $settings = @()
        $parsed = $false
        if ($null -ne $newXml) {
            try { $settings = ConvertFrom-GpoReportXml $newXml; $parsed = $true }
            catch {
                Write-Log "Settings of '$($g.DisplayName)' could not be parsed: $($_.Exception.Message)" 'WARN'
                if (Test-Path -LiteralPath $settingsFile) { $settings = Read-JsonArray $settingsFile }
            }
        }
        else { $settings = Get-StoredSettings -GpoDir $gpoDir }
        if ($parsed -or -not (Test-Path -LiteralPath $settingsFile)) {
            Write-JsonFile -Path $settingsFile -Object @($settings)
        }
        $settingsById[$id] = @($settings)
        if ($parsed -and $null -ne $oldSettings) {
            $diff = Compare-GpoSettings -Old $oldSettings -New $settings
            if ($diff.Count -gt 0) { $settingDiffs[$id] = $diff }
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
                    [void](Update-GpoBackup -Guid $g.Id -GpoDir $gpoDir -Comment "GpoBackup $runIso" -GpParams $gpParams)
                    $backedUp++
                }
                catch {
                    $kept = if ($hasBackup) { 'the previous backup is kept' } else { 'no backup yet' }
                    Write-Log "Backup-GPO of '$($g.DisplayName)' failed, $($kept): $($_.Exception.Message)" 'WARN'
                }
            }
        }
    }
    Write-Log ("{0} GPOs checked in {1:N0} s, {2} new or changed, {3} native backups written" -f $liveGpos.Count, $loopTimer.Elapsed.TotalSeconds, $changedCount, $backedUp)

    # --- Deleted GPOs keep their folder and last backup. GPOs outside the scope keep it too, but are not updated.
    $allGpos = New-Object System.Collections.Generic.List[object]
    foreach ($r in $current.Values) { $allGpos.Add($r) }
    $resolved = Resolve-PreviousGpos -PrevGpos $prevGpos -CurGpos $current -LiveIds $liveIds -GposDir $gposDir -RunIso $runIso
    $prevInScope = $resolved.prev
    $scopeEvents = $resolved.events
    foreach ($p in $resolved.deleted) {
        $settingsById[$p.id] = Get-StoredSettings -GpoDir (Join-Path $gposDir $p.id)
        $allGpos.Add($p)
    }

    if ($scopeRules.Count -gt 0) {
        $usedWmi = @{}
        foreach ($r in $current.Values) { if ($r.wmiFilter) { $usedWmi[[string]$r.wmiFilter] = $true } }
        $wmiFilters = @($wmiFilters | Where-Object { $usedWmi.ContainsKey([string]$_.name) })
        $prevWmi = @((Get-Items $prevWmi) | Where-Object { $usedWmi.ContainsKey([string]$_.name) })
    }

    # --- Changes
    if ($isFirstRun) {
        $baseline = "Initial snapshot: {0} GPOs, {1} linked locations, {2} WMI filters" -f $current.Count, $soms.Count, $wmiFilters.Count
        if ($scopeText) { $baseline += " (only GPOs linked to $scopeText)" }
        $newEvents = @(New-ActivityEntry 'Baseline' $baseline $runIso)
    }
    else {
        $newEvents = Compare-GpoState -PrevGpos $prevInScope -CurGpos $current -PrevSoms $prevSoms -CurSoms $soms `
            -PrevWmi $prevWmi -CurWmi $wmiFilters -RunIso $runIso
        $newEvents = Add-SettingChanges -Events $newEvents -Diffs $settingDiffs -Gpos $current -RunIso $runIso
        $newEvents = Resolve-ScopeEvents -Events $newEvents -ScopeEvents $scopeEvents -ScopeChanged $scopeChanged `
            -ScopeText $scopeText -LastRun $lastRunIso -RunIso $runIso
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
    $health = Get-HealthFindings -CurGpos $current -Soms $soms -Settings $settingsById

    # --- Data files (the Git repository)
    Write-JsonFile -Path (Join-Path $script:DataPath 'links.json') -Object $soms
    Write-JsonFile -Path (Join-Path $script:DataPath 'wmi-filters.json') -Object $wmiFilters
    Write-JsonFile -Path (Join-Path $script:DataPath 'activity.json') -Object $allActivity
    Write-TextFile -Path (Join-Path $script:DataPath '.gitattributes') -Text "* -text`n"
    Write-TextFile -Path (Join-Path $script:DataPath '.gitignore') -Text "secrets/`n*.token`n*.key`nid_*`nbackup.new/`nbackup.old/`n"
    Write-TextFile -Path (Join-Path $script:DataPath 'README.md') -Text (New-RepoReadme -Gpos $allGpos -Activity $allActivity -DomainDns $domainDns -RunIso $runIso)

    # --- Git
    $gitStatus = [ordered]@{ enabled = $false }
    $backupVersions = @{}
    if ($gitEnabled) {
        try {
            $message = New-CommitMessage -Events $newEvents -IsFirstRun $isFirstRun -GpoCount $current.Count
            $gitStatus = Publish-GitRepository -GitCfg $gitCfg -Message $message -WorkPath $basePath
            $pushed = if (-not $gitStatus.remote) { 'no remote, local history only' } else { $gitStatus.pushed }
            Write-Log ("Git: commit {0}, new commit: {1}, pushed: {2}" -f $gitStatus.commit, $gitStatus.committed, $pushed)
            if ($nativeBackup -and $gitStatus.commit) { $backupVersions = Get-GitBackupVersions }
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
        scope               = $scopeText
        health              = $health
        settings            = $settingsById
        backupVersions      = $backupVersions
        activity            = @($allActivity | Select-Object -First 5000)
    }
    New-HtmlReport -TemplatePath $templatePath -OutputPath (Join-Path $reportPath 'index.html') -Data $reportData
    Write-Log "Report written to $(Join-Path $reportPath 'index.html')"

    # --- Mail
    if ($mailEnabled) {
        if ($isFirstRun) { Write-Log 'Mail: first run, nothing to report' }
        elseif ($newEvents.Count -eq 0) { Write-Log 'Mail: no changes, no mail' }
        else {
            try {
                $content = New-MailContent -Events $newEvents -DomainDns $domainDns -RunIso $runIso -ComputerName $env:COMPUTERNAME `
                    -ReportUrl (Get-Setting $mailCfg 'ReportUrl' '') -SubjectPrefix (Get-Setting $mailCfg 'SubjectPrefix' '[GPO]')
                Send-GpoMail -MailCfg $mailCfg -Subject $content.subject -Html $content.html
                Write-Log "Mail sent to $((Get-Items (Get-Setting $mailCfg 'To' @())) -join ', ')"
            }
            catch { Write-Log "Mail could not be sent: $($_.Exception.Message)" 'WARN' }
        }
    }

    # --- State and cleanup
    Write-JsonFile -Path $stateFile -Object ([ordered]@{ lastRun = $runIso; version = $script:ScriptVersion; warnings = $script:WarningCount; scope = $scopeText })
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
    # The GroupPolicy module only works fully in Windows PowerShell 5.1. PowerShell 7 loads it through a
    # compatibility session that returns nested objects as plain text (versions 0, empty trustees).
    if ($PSVersionTable.PSEdition -eq 'Core' -and $IsWindows) {
        $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Write-Host 'PowerShell 7 detected, running the script in Windows PowerShell 5.1 instead.'
        $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-ConfigPath', $ConfigPath)
        if ($TestMail) { $relaunch += '-TestMail' }
        & $winPs @relaunch
        exit $LASTEXITCODE
    }
    if ($TestMail) {
        try { Send-TestMail -ConfigPath $ConfigPath; exit 0 }
        catch { Write-Host "Test mail failed: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
    }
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
        Send-FailureMail -MailCfg $script:MailCfg -ErrorText $_.Exception.Message
        exit 1
    }
    finally {
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
