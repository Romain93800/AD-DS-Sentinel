<#
.SYNOPSIS  Module "domain" + "password_policy": domain, forest and password policies.
.OUTPUTS   @{ domain = ...; password_policy = ...; fine_grained_policies = @() }
.NOTES     Read-only: Get-ADDomain, Get-ADForest, Get-ADObject, Get-ADOptionalFeature,
           Get-ADDefaultDomainPasswordPolicy, Get-ADFineGrainedPasswordPolicy.
#>

function Get-ADSDomain {
    $d = Get-ADDomain @script:ADParams
    $f = Get-ADForest @script:ADParams
    $root = Get-ADRootDSE @script:ADParams
    $config = $root.configurationNamingContext

    $maq = $null
    try { $maq = (Get-ADObject @script:ADParams -Identity $d.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota' }
    catch { Write-ADSWarning "ms-DS-MachineAccountQuota: $($_.Exception.Message)" }

    $dsh = $null; $tsl = $null
    try {
        $ds = Get-ADObject @script:ADParams -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties dSHeuristics, tombstoneLifetime
        $dsh = Get-ADSProp $ds 'dSHeuristics'; $tsl = Get-ADSProp $ds 'tombstoneLifetime'
    } catch { Write-ADSWarning "Directory Service: $($_.Exception.Message)" }

    $recycle = $null
    try {
        $feat = Get-ADOptionalFeature @script:ADParams -Filter "Name -eq 'Recycle Bin Feature'"
        $recycle = (@($feat.EnabledScopes).Count -gt 0)
    } catch { Write-ADSWarning "Recycle Bin: $($_.Exception.Message)" }

    # SYSVOL replication: native DFSR, DFSR migration state, or FRS
    $sysvol = $null; $state = $null
    try {
        $dfsrSysvol = Get-ADObject @script:ADParams -LDAPFilter '(objectClass=*)' -SearchBase "CN=DFSR-GlobalSettings,CN=System,$($d.DistinguishedName)" -SearchScope Base -Properties 'msDFSR-Flags' -ErrorAction Stop
        $flags = Get-ADSProp $dfsrSysvol 'msDFSR-Flags'
        $hasGroup = [bool](Get-ADObject @script:ADParams -LDAPFilter '(objectClass=*)' -SearchBase "CN=DFSR-GlobalSettings,CN=System,$($d.DistinguishedName)" -SearchScope OneLevel -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Domain System Volume' })
        if ($null -ne $flags) { $state = [int]([int]$flags / 16) }
        if ($state -eq 3 -or ($null -eq $flags -and $hasGroup)) { $sysvol = 'DFSR' } else { $sysvol = 'FRS' }
    } catch {
        try {
            $frs = Get-ADObject @script:ADParams -LDAPFilter '(objectClass=*)' -SearchBase "CN=File Replication Service,CN=System,$($d.DistinguishedName)" -SearchScope OneLevel -ErrorAction Stop
            if ($frs) { $sysvol = 'FRS'; $state = 0 }
        } catch { Write-ADSWarning "SYSVOL replication: indéterminé" }
    }

    return [ordered]@{
        dns_root              = $d.DNSRoot
        netbios_name          = $d.NetBIOSName
        distinguished_name    = $d.DistinguishedName
        sid                   = $d.DomainSID.Value
        forest                = $f.Name
        domain_mode           = [string]$d.DomainMode
        forest_mode           = [string]$f.ForestMode
        pdc_emulator          = $d.PDCEmulator
        configuration_dn      = $config
        machine_account_quota = $maq
        ds_heuristics         = $dsh
        recycle_bin_enabled   = $recycle
        tombstone_lifetime    = $tsl
        laps_legacy_schema    = (Test-ADSSchemaAttribute 'ms-Mcs-AdmPwdExpirationTime')
        laps_windows_schema   = (Test-ADSSchemaAttribute 'msLAPS-PasswordExpirationTime')
        java_schema           = (Test-ADSSchemaAttribute 'javaClassName')
        sysvol_replication    = $sysvol
        dfsr_migration_state  = $state
    }
}

function ConvertTo-ADSPolicy {
    param($p)
    return [ordered]@{
        min_length                  = $p.MinPasswordLength
        complexity_enabled          = $p.ComplexityEnabled
        reversible_encryption       = $p.ReversibleEncryptionEnabled
        lockout_threshold           = $p.LockoutThreshold
        lockout_duration_minutes    = $p.LockoutDuration.TotalMinutes
        lockout_observation_minutes = $p.LockoutObservationWindow.TotalMinutes
        max_age_days                = $p.MaxPasswordAge.TotalDays
        min_age_days                = $p.MinPasswordAge.TotalDays
        history_count               = $p.PasswordHistoryCount
    }
}

function Get-ADSPasswordPolicy {
    $default = ConvertTo-ADSPolicy (Get-ADDefaultDomainPasswordPolicy @script:ADParams)
    $fgpp = @()
    try {
        $fgpp = @(Get-ADFineGrainedPasswordPolicy @script:ADParams -Filter * | ForEach-Object {
            $o = ConvertTo-ADSPolicy $_
            $o.name = $_.Name; $o.dn = $_.DistinguishedName; $o.precedence = $_.Precedence
            $o.applies_to = ConvertTo-ADSStringArray $_.AppliesTo
            $o
        })
    } catch { Write-ADSWarning "FGPP: $($_.Exception.Message)" }
    return [ordered]@{ password_policy = $default; fine_grained_policies = $fgpp; __count = $fgpp.Count }
}
