<#
.SYNOPSIS  Module "acls": DACL and owner of sensitive objects.
.DESCRIPTION
    Objects: domain head, AdminSDHolder, Tier 0 groups (by SID), all OUs, all GPO containers,
    protected accounts (adminCount=1) and domain controller computer objects.
    Pure read ACEs (ReadProperty, ListChildren, GenericRead...) are dropped to keep the snapshot small:
    they never grant control.
.NOTES     Read-only: System.DirectoryServices.DirectoryEntry.ObjectSecurity (read), Get-ADObject.
#>

$script:ReadOnlyRights = @('ReadProperty', 'ListChildren', 'ListObject', 'ReadControl', 'GenericRead', 'GenericExecute', 'Synchronize')

function Get-ADSObjectAcl {
    param([string]$Dn, [string]$Type, [string]$Name, [string]$Server)
    $escaped = $Dn -replace '/', '\/'
    $path = if ($Server) { "LDAP://$Server/$escaped" } else { "LDAP://$escaped" }
    $de = New-Object System.DirectoryServices.DirectoryEntry($path)
    $de.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]'Owner, Group, Dacl'
    $sd = $de.ObjectSecurity
    $owner = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $aces = New-Object System.Collections.ArrayList
    foreach ($r in $sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $rights = $r.ActiveDirectoryRights.ToString()
        $tokens = $rights -split ',\s*'
        if (@($tokens | Where-Object { $script:ReadOnlyRights -notcontains $_ }).Count -eq 0) { continue }
        $sid = $r.IdentityReference.Value
        [void]$aces.Add([ordered]@{
            trustee_sid           = $sid
            trustee               = Resolve-ADSSidName $sid
            rights                = $rights
            type                  = $r.AccessControlType.ToString()
            object_type           = $r.ObjectType.ToString().ToLower()
            inherited_object_type = $r.InheritedObjectType.ToString().ToLower()
            is_inherited          = [bool]$r.IsInherited
            inheritance_type      = $r.InheritanceType.ToString()
        })
    }
    $de.Dispose()
    return [ordered]@{ object_dn = $Dn; object_name = $Name; object_type = $Type; owner_sid = $owner
        owner = Resolve-ADSSidName $owner; aces = $aces.ToArray() }
}

function Get-ADSAcls {
    $d = Get-ADDomain @script:ADParams
    $server = if ($script:ADParams.ContainsKey('Server')) { $script:ADParams.Server } else { $d.PDCEmulator }
    $dn = $d.DistinguishedName
    $dsid = $d.DomainSID.Value
    $targets = New-Object System.Collections.ArrayList
    [void]$targets.Add(@($dn, 'domain', $d.DNSRoot))
    [void]$targets.Add(@("CN=AdminSDHolder,CN=System,$dn", 'adminsdholder', 'AdminSDHolder'))
    foreach ($sid in @("$dsid-512", "$dsid-518", "$dsid-519", "$dsid-520", "$dsid-526", "$dsid-527", 'S-1-5-32-544', 'S-1-5-32-548',
            'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')) {
        try { $g = Get-ADGroup @script:ADParams -Identity $sid; [void]$targets.Add(@($g.DistinguishedName, 'group', $g.Name)) } catch { }
    }
    Get-ADOrganizationalUnit @script:ADParams -Filter * | ForEach-Object { [void]$targets.Add(@($_.DistinguishedName, 'ou', $_.Name)) }
    Get-ADObject @script:ADParams -SearchBase "CN=Policies,CN=System,$dn" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName |
        ForEach-Object { [void]$targets.Add(@($_.DistinguishedName, 'gpo', $_.displayName)) }
    Get-ADObject @script:ADParams -LDAPFilter '(&(adminCount=1)(objectCategory=person)(objectClass=user))' -Properties sAMAccountName |
        ForEach-Object { [void]$targets.Add(@($_.DistinguishedName, 'user', $_.sAMAccountName)) }
    Get-ADComputer @script:ADParams -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=8192)' |
        ForEach-Object { [void]$targets.Add(@($_.DistinguishedName, 'computer', $_.Name)) }

    $acls = New-Object System.Collections.ArrayList
    foreach ($t in $targets) {
        try { [void]$acls.Add((Get-ADSObjectAcl -Dn $t[0] -Type $t[1] -Name $t[2] -Server $server)) }
        catch { Write-ADSWarning "ACL $($t[0]): $($_.Exception.Message)" }
    }
    return [ordered]@{ acls = $acls.ToArray(); __count = $acls.Count }
}
