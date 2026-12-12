<#
.SYNOPSIS
    AD Sentinel - read-only Active Directory collector.

.DESCRIPTION
    Collects the configuration data analysed by AD Sentinel and writes a versioned JSON snapshot
    (schema 1.x, see docs/SNAPSHOT_SCHEMA.md). The collector NEVER modifies Active Directory:
    it only uses Get-* cmdlets, LDAP/ADSI reads, remote registry/service/event reads (WinRM) and
    SYSVOL file reads. The only file written is the snapshot given by -OutputPath.

    Requirements: Windows PowerShell 5.1 or PowerShell 7, RSAT ActiveDirectory module,
    optional GroupPolicy and DnsServer modules. A standard domain user account is enough for most
    modules; host checks need WinRM read access on the domain controllers (e.g. member of
    "Event Log Readers" + "Remote Management Users", or an audit account delegated accordingly).

.PARAMETER OutputPath
    Path of the JSON snapshot to create.
.PARAMETER Server
    Domain controller to query (defaults to the locator's choice).
.PARAMETER Modules
    Subset of modules to run (comma separated or array). Default: all.
.PARAMETER SkipHostChecks
    Do not connect to the domain controllers through WinRM (registry/SMB/services/patches).

.EXAMPLE
    .\Invoke-ADSentinelCollector.ps1 -OutputPath C:\Temp\adsentinel-snapshot.json -Verbose
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$Server,
    [string[]]$Modules = @('domain', 'password_policy', 'domain_controllers', 'users', 'computers', 'service_accounts',
        'privileged_groups', 'trusts', 'ous', 'gpos', 'gpo_settings', 'gpp', 'acls', 'adcs', 'sites', 'replication', 'dns', 'dns_acls', 'file_acls'),
    [switch]$SkipHostChecks
)

Set-StrictMode -Version 1
$ErrorActionPreference = 'Stop'
$CollectorVersion = '0.1.0'
$SchemaVersion = '1.0'

$Modules = @($Modules | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($Server -and $Server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') { throw "Nom de serveur invalide : $Server" }

Import-Module ActiveDirectory -ErrorAction Stop
foreach ($f in @('Common', 'Domain', 'Accounts', 'PrivilegedGroups', 'Infrastructure', 'GroupPolicy', 'Acl', 'Adcs')) {
    . (Join-Path $PSScriptRoot "modules\$f.ps1")
}
Use-ADSServer -Server $Server

$started = (Get-Date).ToUniversalTime().ToString('o')
$snapshot = [ordered]@{
    schema_version = $SchemaVersion
    collector      = [ordered]@{ name = 'AD Sentinel Collector'; version = $CollectorVersion; host = $env:COMPUTERNAME
        run_as = "$env:USERDOMAIN\$env:USERNAME"; ps_version = $PSVersionTable.PSVersion.ToString(); server = $Server
        started_at = $started; finished_at = $null }
    collection     = $null
}

function Merge-ADSResult {
    param($Result)
    if ($Result -is [System.Collections.IDictionary]) { foreach ($k in @($Result.Keys)) { $snapshot[$k] = $Result[$k] } }
}

# The domain module is mandatory: without it the snapshot cannot be analysed.
$domain = Invoke-ADSModule -Name 'domain' -Commands @('Get-ADDomain', 'Get-ADForest', 'Get-ADOptionalFeature', 'Get-ADObject (dSHeuristics, MachineAccountQuota, DFSR)') -ScriptBlock { Get-ADSDomain }
if ($null -eq $domain) { throw "Module 'domain' en échec : $($script:ADSCollection['domain'].error)" }
$snapshot['domain'] = $domain

$plan = [ordered]@{
    password_policy    = @{ c = @('Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy -Filter *'); b = { Get-ADSPasswordPolicy } }
    domain_controllers = @{ c = @('Get-ADDomainController -Filter *', 'Invoke-Command <DC> { Get-ItemProperty NTDS/Lsa/LanmanServer/Netlogon ; Get-SmbServerConfiguration ; Win32_Service Spooler/WebClient ; Get-HotFix ; Get-WinEvent 2887 }'); b = { Get-ADSDomainControllers -SkipHostChecks:$SkipHostChecks } }
    users              = @{ c = @('Get-ADUser -Filter * -Properties ...'); b = { Get-ADSUsers } }
    computers          = @{ c = @('Get-ADComputer -Filter * -Properties ...'); b = { Get-ADSComputers } }
    service_accounts   = @{ c = @('Get-ADServiceAccount -Filter *'); b = { Get-ADSServiceAccounts } }
    privileged_groups  = @{ c = @('Get-ADGroup <SID> -Properties member', 'Get-ADObject <membre> (résolution récursive)'); b = { Get-ADSPrivilegedGroups } }
    trusts             = @{ c = @('Get-ADTrust -Filter * -Properties whenChanged, msDS-SupportedEncryptionTypes'); b = { Get-ADSTrusts } }
    ous                = @{ c = @('Get-ADOrganizationalUnit -Filter * -Properties gPLink, gPOptions'); b = { Get-ADSOrganizationalUnits } }
    gpos               = @{ c = @('Get-GPO -All', 'Get-GPPermission -All', 'Get-ADObject (gPLink=*)'); b = { Get-ADSGpos } }
    gpo_settings       = @{ c = @('Get-ChildItem \\<domaine>\SYSVOL\<domaine>\Policies', 'ReadAllBytes GptTmpl.inf, Machine\Registry.pol'); b = { Get-ADSGpoSettings } }
    gpp                = @{ c = @('Get-ChildItem \\<domaine>\SYSVOL\<domaine>\Policies -Recurse -Include Groups.xml,...'); b = { Get-ADSGppPasswords } }
    acls               = @{ c = @('DirectoryEntry.ObjectSecurity.GetAccessRules() sur les objets sensibles'); b = { Get-ADSAcls } }
    adcs               = @{ c = @('Get-ADObject -SearchBase CN=Enrollment Services,CN=Public Key Services,... (pKIEnrollmentService)', 'Get-ADObject -SearchBase CN=Certificate Templates,... (pKICertificateTemplate) + DACL'); b = { Get-ADSAdcs } }
    sites              = @{ c = @('Get-ADReplicationSite -Filter *', 'Get-ADReplicationSubnet -Filter *'); b = { Get-ADSSites } }
    replication        = @{ c = @('Get-ADReplicationFailure -Scope Domain'); b = { Get-ADSReplication } }
    file_acls          = @{ c = @('Get-Acl sur les scripts (scripts.ini, psscripts.ini, scriptPath) et fichiers GPP (Files.xml fromPath)'); b = { Get-ADSDeployedFileAcls } }
    dns_acls           = @{ c = @('Get-ADObject -SearchBase DC=DomainDnsZones / DC=ForestDnsZones (dnsZone) + DACL'); b = { Get-ADSDnsZoneAcls } }
    dns                = @{ c = @('Get-DnsServerZone -ComputerName <DC>'); b = { Get-ADSDns } }
}
foreach ($name in $plan.Keys) {
    if ($Modules -notcontains $name) {
        $script:ADSCollection[$name] = [ordered]@{ status = 'skipped'; duration_ms = 0; error = $null; warnings = @(); commands = @(); count = $null }
        continue
    }
    Merge-ADSResult (Invoke-ADSModule -Name $name -Commands $plan[$name].c -ScriptBlock $plan[$name].b)
}

$snapshot.collector.finished_at = (Get-Date).ToUniversalTime().ToString('o')
$snapshot.collection = $script:ADSCollection
$json = $snapshot | ConvertTo-Json -Depth 10 -Compress
[System.IO.File]::WriteAllText($OutputPath, $json, (New-Object System.Text.UTF8Encoding($false)))

$failed = @($script:ADSCollection.Keys | Where-Object { $script:ADSCollection[$_].status -eq 'failed' })
Write-Host ("Snapshot écrit : {0} ({1:N0} octets). Modules en échec : {2}" -f $OutputPath, (Get-Item -LiteralPath $OutputPath).Length, ($(if ($failed) { $failed -join ', ' } else { 'aucun' })))
'ADS-RESULT:' + (@{ output = $OutputPath; failed = $failed } | ConvertTo-Json -Compress)
