<#
.SYNOPSIS
    Helpers shared by all AD Sentinel collector modules.
.DESCRIPTION
    READ-ONLY. This file and every module only use Get-* cmdlets, LDAP/ADSI reads,
    remote registry/service/event reads and SYSVOL file reads. A unit test
    (backend/tests/test_security.py) rejects any modifying cmdlet.
    Compatible Windows PowerShell 5.1 and PowerShell 7.
#>

$script:ADSCollection = [ordered]@{}
$script:ADParams = @{}
$script:SidNameCache = @{}

function Use-ADSServer {
    param([string]$Server)
    if ($Server) { $script:ADParams = @{ Server = $Server } }
}

function ConvertTo-ADSDate {
    <# FileTime (Int64), DateTime or $null -> ISO 8601 UTC string or $null #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime().ToString('o') }
    try { $n = [Int64]$Value } catch { return $null }
    if ($n -le 0 -or $n -eq [Int64]::MaxValue) { return $null }
    try { return [DateTime]::FromFileTimeUtc($n).ToString('o') } catch { return $null }
}

function Get-ADSProp {
    <# Safe property read (returns $null when the attribute is absent) #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-ADSStringArray {
    param($Value)
    if ($null -eq $Value) { return ,@() }
    return ,@($Value | ForEach-Object { [string]$_ })
}

function Resolve-ADSSidName {
    param([string]$Sid)
    if (-not $Sid) { return $null }
    if ($script:SidNameCache.ContainsKey($Sid)) { return $script:SidNameCache[$Sid] }
    $name = $null
    try { $name = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { $name = $null }
    $script:SidNameCache[$Sid] = $name
    return $name
}

function Get-ADSSidsFromSecurityDescriptor {
    <# Extract trustee SIDs from an ActiveDirectorySecurity value (e.g. msDS-AllowedToActOnBehalfOfOtherIdentity) #>
    param($Descriptor)
    if ($null -eq $Descriptor) { return ,@() }
    try {
        return ,@($Descriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    } catch { return ,@() }
}

function Test-ADSSchemaAttribute {
    param([string]$LdapDisplayName)
    try {
        $schema = (Get-ADRootDSE @script:ADParams).schemaNamingContext
        $o = Get-ADObject @script:ADParams -SearchBase $schema -LDAPFilter "(lDAPDisplayName=$LdapDisplayName)" -ErrorAction Stop
        return [bool]$o
    } catch { return $false }
}

function Invoke-ADSModule {
    <#
    .SYNOPSIS Runs one collection module, times it and records its status. Never throws.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [string[]]$Commands = @()
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $status = [ordered]@{ status = 'ok'; duration_ms = 0; error = $null; warnings = @(); commands = $Commands; count = $null }
    $script:ADSWarnings = New-Object System.Collections.ArrayList
    $result = $null
    try {
        $result = & $ScriptBlock
        if ($script:ADSWarnings.Count -gt 0) { $status.status = 'partial' }
    } catch {
        $status.status = 'failed'
        $status.error = $_.Exception.Message
        $result = $null
    }
    $sw.Stop()
    $status.duration_ms = [int]$sw.ElapsedMilliseconds
    $status.warnings = @($script:ADSWarnings | Select-Object -First 50)
    if ($result -is [System.Collections.IDictionary] -and $result.Contains('__count')) {
        $status.count = $result['__count']; $result.Remove('__count')
    }
    $script:ADSCollection[$Name] = $status
    Write-Verbose ("[{0}] {1} en {2} ms {3}" -f $Name, $status.status, $status.duration_ms, $status.error)
    return $result
}

function Write-ADSWarning {
    param([string]$Message)
    [void]$script:ADSWarnings.Add($Message)
}
