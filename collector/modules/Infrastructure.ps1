<#
.SYNOPSIS  Modules "domain_controllers", "trusts", "sites", "replication", "dns".
.NOTES     Read-only. Host checks on DCs use WinRM (Invoke-Command) and only READ:
           registry values (Get-ItemProperty), SMB server configuration, Spooler/WebClient service state (CIM),
           installed hotfixes (Get-HotFix) and event 2887 of the Directory Service log.
#>

$script:DcHostBlock = {
    $r = [ordered]@{ registry_ok = $false; registry = [ordered]@{}; smb = [ordered]@{ enable_smb1 = $null; require_signing = $null }
        spooler = $null; webclient = $null; last_hotfix = $null; ldap_unsigned_binds_24h = $null; ldap_simple_binds_no_ssl_24h = $null; errors = @() }
    try {
        $ntds = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
        $msv = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
        $r.registry.LDAPServerIntegrity = $ntds.LDAPServerIntegrity
        $r.registry.LdapEnforceChannelBinding = $ntds.LdapEnforceChannelBinding
        $r.registry.LmCompatibilityLevel = $lsa.LmCompatibilityLevel
        $r.registry.NoLMHash = $lsa.NoLMHash
        $r.registry.RestrictNTLMInDomain = if ($msv) { $msv.RestrictNTLMInDomain } else { $null }
        $r.registry.RestrictAnonymous = $lsa.RestrictAnonymous
        $r.registry.RestrictAnonymousSAM = $lsa.RestrictAnonymousSAM
        $r.registry.EveryoneIncludesAnonymous = $lsa.EveryoneIncludesAnonymous
        $srv = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
        $r.registry.RestrictNullSessAccess = if ($srv) { $srv.RestrictNullSessAccess } else { $null }
        $netlogon = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue
        $r.registry.RefusePasswordChange = if ($netlogon) { $netlogon.RefusePasswordChange } else { $null }
        $r.registry_ok = $true
    } catch { $r.errors += "registry: $($_.Exception.Message)" }
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $r.smb.enable_smb1 = [bool]$smb.EnableSMB1Protocol
        $r.smb.require_signing = [bool]$smb.RequireSecuritySignature
    } catch {
        $lp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
        if ($lp) {
            if ($null -ne $lp.SMB1) { $r.smb.enable_smb1 = ($lp.SMB1 -ne 0) }
            if ($null -ne $lp.RequireSecuritySignature) { $r.smb.require_signing = ($lp.RequireSecuritySignature -ne 0) }
        }
        $r.errors += "smb: $($_.Exception.Message)"
    }
    try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Spooler'" -ErrorAction Stop
        if ($svc) {
            $start = switch ($svc.StartMode) { 'Auto' { 'Automatic' } default { [string]$svc.StartMode } }
            $r.spooler = [ordered]@{ status = [string]$svc.State; start_type = $start }
        } else { $r.spooler = [ordered]@{ status = 'Absent'; start_type = 'Disabled' } }
    } catch { $r.errors += "spooler: $($_.Exception.Message)" }
    try {
        $wc = Get-CimInstance -ClassName Win32_Service -Filter "Name='WebClient'" -ErrorAction Stop
        if ($wc) {
            $start = switch ($wc.StartMode) { 'Auto' { 'Automatic' } default { [string]$wc.StartMode } }
            $r.webclient = [ordered]@{ status = [string]$wc.State; start_type = $start }
        } else { $r.webclient = [ordered]@{ status = 'Absent'; start_type = 'Disabled' } }
    } catch { $r.errors += "webclient: $($_.Exception.Message)" }
    try {
        $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($hf) { $r.last_hotfix = [ordered]@{ id = $hf.HotFixID; installed_on = $hf.InstalledOn.ToUniversalTime().ToString('o') } }
    } catch { $r.errors += "hotfix: $($_.Exception.Message)" }
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 2887; StartTime = (Get-Date).AddHours(-25) } -MaxEvents 1 -ErrorAction Stop
        $simple = [int]$ev.Properties[0].Value; $sasl = [int]$ev.Properties[1].Value
        $r.ldap_simple_binds_no_ssl_24h = $simple
        $r.ldap_unsigned_binds_24h = $simple + $sasl
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $r.ldap_unsigned_binds_24h = 0; $r.ldap_simple_binds_no_ssl_24h = 0 }
        else { $r.errors += "event2887: $($_.Exception.Message)" }
    }
    return $r
}

function Get-ADSDomainControllers {
    param([switch]$SkipHostChecks)
    $opt = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 120000
    $list = @(Get-ADDomainController @script:ADParams -Filter * | ForEach-Object {
        $dc = $_
        $hostInfo = $null
        if (-not $SkipHostChecks) {
            try {
                $h = Invoke-Command -ComputerName $dc.HostName -ScriptBlock $script:DcHostBlock -SessionOption $opt -ErrorAction Stop
                $hostInfo = [ordered]@{ reachable = $true; error = (@($h.errors) -join ' | '); registry_ok = [bool]$h.registry_ok
                    registry = $h.registry; smb = $h.smb; spooler = $h.spooler; webclient = $h.webclient; last_hotfix = $h.last_hotfix
                    ldap_unsigned_binds_24h = $h.ldap_unsigned_binds_24h; ldap_simple_binds_no_ssl_24h = $h.ldap_simple_binds_no_ssl_24h }
                if (@($h.errors).Count -gt 0) { Write-ADSWarning "$($dc.HostName): $(@($h.errors) -join ' | ')" }
            } catch {
                $hostInfo = [ordered]@{ reachable = $false; error = $_.Exception.Message }
                Write-ADSWarning "$($dc.HostName) injoignable (WinRM) : $($_.Exception.Message)"
            }
        }
        [ordered]@{
            name              = $dc.Name
            hostname          = $dc.HostName
            computer_dn       = $dc.ComputerObjectDN
            site              = $dc.Site
            os                = $dc.OperatingSystem
            os_version        = $dc.OperatingSystemVersion
            ipv4              = $dc.IPv4Address
            is_global_catalog = [bool]$dc.IsGlobalCatalog
            is_read_only      = [bool]$dc.IsReadOnly
            fsmo_roles        = ConvertTo-ADSStringArray $dc.OperationMasterRoles
            host              = $hostInfo
        }
    })
    return [ordered]@{ domain_controllers = $list; __count = $list.Count }
}

function Get-ADSTrusts {
    $list = @(Get-ADTrust @script:ADParams -Filter * -Properties whenChanged, 'msDS-SupportedEncryptionTypes' | ForEach-Object {
        [ordered]@{
            name                       = $_.Name
            target                     = $_.Target
            direction                  = [string]$_.Direction
            trust_type                 = [string]$_.TrustType
            forest_transitive          = [bool]$_.ForestTransitive
            intra_forest               = [bool]$_.IntraForest
            sid_filtering_quarantined  = [bool]$_.SIDFilteringQuarantined
            sid_filtering_forest_aware = [bool]$_.SIDFilteringForestAware
            selective_authentication   = [bool]$_.SelectiveAuthentication
            tgt_delegation             = [bool]$_.TGTDelegation
            uses_aes_keys              = [bool]$_.UsesAESKeys
            trust_attributes           = [int]$_.TrustAttributes
            supported_enc_types        = Get-ADSProp $_ 'msDS-SupportedEncryptionTypes'
            when_changed               = ConvertTo-ADSDate (Get-ADSProp $_ 'whenChanged')
        }
    })
    return [ordered]@{ trusts = $list; __count = $list.Count }
}

function Get-ADSSites {
    $subnets = @(Get-ADReplicationSubnet @script:ADParams -Filter * -Properties Site | ForEach-Object {
        $siteName = if ($_.Site) { ($_.Site -split ',')[0] -replace '^CN=', '' } else { $null }
        [ordered]@{ name = $_.Name; site = $siteName }
    })
    $sites = @(Get-ADReplicationSite @script:ADParams -Filter * | ForEach-Object {
        $n = $_.Name
        [ordered]@{ name = $n; dn = $_.DistinguishedName; subnets = @($subnets | Where-Object { $_.site -eq $n } | ForEach-Object { $_.name }) }
    })
    return [ordered]@{ sites = $sites; subnets = $subnets; __count = $sites.Count }
}

function Get-ADSReplication {
    $d = Get-ADDomain @script:ADParams
    $list = @(Get-ADReplicationFailure @script:ADParams -Target $d.DNSRoot -Scope Domain -ErrorAction Stop | ForEach-Object {
        [ordered]@{ server = [string]$_.Server; partner = [string]$_.Partner; failure_count = [int]$_.FailureCount
            first_failure = ConvertTo-ADSDate $_.FirstFailureTime; last_error = [int]$_.LastError }
    })
    return [ordered]@{ replication_failures = $list; __count = $list.Count }
}

function Get-ADSDns {
    if (-not (Get-Module -ListAvailable -Name DnsServer)) { throw 'Module DnsServer absent (RSAT-DNS-Server)' }
    Import-Module DnsServer -ErrorAction Stop
    $zones = New-Object System.Collections.ArrayList
    foreach ($dc in @(Get-ADDomainController @script:ADParams -Filter *)) {
        try {
            Get-DnsServerZone -ComputerName $dc.HostName -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated } | ForEach-Object {
                [void]$zones.Add([ordered]@{ server = $dc.HostName; name = $_.ZoneName; dynamic_update = [string]$_.DynamicUpdate
                        is_ds_integrated = [bool]$_.IsDsIntegrated; zone_type = [string]$_.ZoneType; is_reverse = [bool]$_.IsReverseLookupZone })
            }
        } catch { Write-ADSWarning "DNS $($dc.HostName): $($_.Exception.Message)" }
    }
    return [ordered]@{ dns_zones = $zones.ToArray(); __count = $zones.Count }
}
