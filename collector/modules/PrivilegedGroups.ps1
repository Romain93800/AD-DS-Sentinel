<#
.SYNOPSIS  Module "privileged_groups": direct and effective (recursive) members of Tier 0 groups,
           with the nesting path of every indirect member.
.NOTES     Read-only: Get-ADDomain, Get-ADForest, Get-ADGroup, Get-ADObject.
           Groups are identified by SID/RID (language independent). Enterprise/Schema/Enterprise Key Admins
           are read from the forest root domain.
#>

function Get-ADSPrivilegedGroups {
    $d = Get-ADDomain @script:ADParams
    $f = Get-ADForest @script:ADParams
    $dsid = $d.DomainSID.Value
    $rootSid = $dsid
    $rootParams = $script:ADParams
    if ($f.RootDomain -ne $d.DNSRoot) {
        try { $rd = Get-ADDomain -Identity $f.RootDomain -Server $f.RootDomain; $rootSid = $rd.DomainSID.Value; $rootParams = @{ Server = $f.RootDomain } }
        catch { Write-ADSWarning "Forêt racine injoignable : $($_.Exception.Message)" }
    }
    $targets = [ordered]@{
        enterprise_admins            = @("$rootSid-519", $rootParams)
        schema_admins                = @("$rootSid-518", $rootParams)
        enterprise_key_admins        = @("$rootSid-527", $rootParams)
        domain_admins                = @("$dsid-512", $script:ADParams)
        administrators               = @('S-1-5-32-544', $script:ADParams)
        account_operators            = @('S-1-5-32-548', $script:ADParams)
        server_operators             = @('S-1-5-32-549', $script:ADParams)
        print_operators              = @('S-1-5-32-550', $script:ADParams)
        backup_operators             = @('S-1-5-32-551', $script:ADParams)
        group_policy_creator_owners  = @("$dsid-520", $script:ADParams)
        key_admins                   = @("$dsid-526", $script:ADParams)
        domain_controllers           = @("$dsid-516", $script:ADParams)
        read_only_domain_controllers = @("$dsid-521", $script:ADParams)
        protected_users              = @("$dsid-525", $script:ADParams)
        # Not privileged: collected for the anonymous-access checks (members Anonymous Logon / Everyone / Authenticated Users)
        pre_windows_2000             = @('S-1-5-32-554', $script:ADParams)
        # Protected by AdminSDHolder (needed to recognise legitimate adminCount=1 accounts), not Tier 0
        replicator                   = @('S-1-5-32-552', $script:ADParams)
        # RODC password replication policy groups (not privileged)
        allowed_rodc_prg             = @("$dsid-571", $script:ADParams)
        denied_rodc_prg              = @("$dsid-572", $script:ADParams)
    }
    $cache = @{}
    $resolve = {
        param([string]$Dn, $Params)
        if ($cache.ContainsKey($Dn)) { return $cache[$Dn] }
        $o = $null
        try { $o = Get-ADObject @Params -Identity $Dn -Properties objectClass, objectSid, sAMAccountName, userAccountControl, member }
        catch { try { $o = Get-ADObject -Server "$($f.Name):3268" -Identity $Dn -Properties objectClass, objectSid, sAMAccountName, userAccountControl } catch { $o = $null } }
        $info = if ($o) {
            $uac = Get-ADSProp $o 'userAccountControl'
            [ordered]@{ dn = $o.DistinguishedName; sid = (Get-ADSProp $o 'objectSid').Value; name = (Get-ADSProp $o 'sAMAccountName')
                object_class = [string]$o.ObjectClass; enabled = if ($null -ne $uac) { -not ([int]$uac -band 2) } else { $null }
                members = ConvertTo-ADSStringArray (Get-ADSProp $o 'member') }
        } else { [ordered]@{ dn = $Dn; sid = $null; name = $null; object_class = 'unresolved'; enabled = $null; members = @() } }
        $cache[$Dn] = $info
        return $info
    }
    $groups = New-Object System.Collections.ArrayList
    foreach ($key in $targets.Keys) {
        $sid, $params = $targets[$key]
        try { $g = Get-ADGroup @params -Identity $sid -Properties member }
        catch { Write-ADSWarning "${key}: $($_.Exception.Message)"; continue }
        $direct = @(); $effective = New-Object System.Collections.ArrayList
        $seen = @{}
        $queue = New-Object System.Collections.Queue
        foreach ($m in @($g.member)) { $queue.Enqueue(@([string]$m, @())) }
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue(); $mdn = $item[0]; $path = $item[1]
            $info = & $resolve $mdn $params
            $entry = [ordered]@{ dn = $info.dn; sid = $info.sid; name = $info.name; object_class = $info.object_class; enabled = $info.enabled; path = @($path) }
            if ($path.Count -eq 0) { $direct += $entry }
            if ($info.object_class -eq 'group') {
                if ($seen.ContainsKey($info.dn)) { continue }
                $seen[$info.dn] = $true
                foreach ($sub in $info.members) { $queue.Enqueue(@([string]$sub, @($path + $info.dn))) }
            } elseif (-not $seen.ContainsKey("m:" + $info.dn)) {
                $seen["m:" + $info.dn] = $true
                [void]$effective.Add($entry)
            }
        }
        [void]$groups.Add([ordered]@{ key = $key; name = $g.Name; dn = $g.DistinguishedName; sid = $g.SID.Value
                direct_members = @($direct | ForEach-Object { $_ }); effective_members = $effective.ToArray() })
    }
    # DnsAdmins has no well-known RID
    try {
        $dns = Get-ADGroup @script:ADParams -Filter "Name -eq 'DnsAdmins'" -Properties member | Select-Object -First 1
        if ($dns) {
            $eff = @(Get-ADGroupMember @script:ADParams -Identity $dns -Recursive | ForEach-Object {
                [ordered]@{ dn = $_.distinguishedName; sid = $_.SID.Value; name = $_.SamAccountName; object_class = $_.objectClass; enabled = $null; path = @() } })
            $dir = @(@($dns.member) | ForEach-Object { $i = & $resolve ([string]$_) $script:ADParams
                [ordered]@{ dn = $i.dn; sid = $i.sid; name = $i.name; object_class = $i.object_class; enabled = $i.enabled; path = @() } })
            [void]$groups.Add([ordered]@{ key = 'dns_admins'; name = $dns.Name; dn = $dns.DistinguishedName; sid = $dns.SID.Value
                    direct_members = $dir; effective_members = $eff })
        }
    } catch { Write-ADSWarning "DnsAdmins: $($_.Exception.Message)" }
    return [ordered]@{ privileged_groups = $groups.ToArray(); __count = $groups.Count }
}
