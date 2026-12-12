<#
.SYNOPSIS  Modules "users", "computers", "service_accounts".
.NOTES     Read-only: Get-ADUser, Get-ADComputer, Get-ADServiceAccount.
           Sensitive password-like attributes are tested for PRESENCE only: their values are never stored.
#>

$script:SensitiveAttributes = @('userPassword', 'unixUserPassword', 'msSFU30Password', 'orclCommonAttribute', 'os400Password')

function Get-ADSUsers {
    $present = @($script:SensitiveAttributes | Where-Object { Test-ADSSchemaAttribute $_ })
    $props = @('userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'servicePrincipalName', 'adminCount',
        'primaryGroupID', 'sIDHistory', 'msDS-SupportedEncryptionTypes', 'msDS-AllowedToDelegateTo',
        'msDS-AllowedToActOnBehalfOfOtherIdentity', 'displayName', 'userPrincipalName', 'mail', 'scriptPath') + $present
    $users = New-Object System.Collections.ArrayList
    Get-ADUser @script:ADParams -Filter * -Properties $props -ResultPageSize 1000 | ForEach-Object {
        $u = $_
        $sensitive = @($present | Where-Object { $null -ne (Get-ADSProp $u $_) -and @((Get-ADSProp $u $_)).Count -gt 0 })
        [void]$users.Add([ordered]@{
            sam                    = $u.SamAccountName
            dn                     = $u.DistinguishedName
            sid                    = $u.SID.Value
            enabled                = [bool]$u.Enabled
            uac                    = [int](Get-ADSProp $u 'userAccountControl')
            display_name           = Get-ADSProp $u 'displayName'
            last_logon             = ConvertTo-ADSDate (Get-ADSProp $u 'lastLogonTimestamp')
            pwd_last_set           = ConvertTo-ADSDate (Get-ADSProp $u 'pwdLastSet')
            when_created           = ConvertTo-ADSDate (Get-ADSProp $u 'whenCreated')
            spns                   = ConvertTo-ADSStringArray (Get-ADSProp $u 'servicePrincipalName')
            admin_count            = Get-ADSProp $u 'adminCount'
            supported_enc_types    = Get-ADSProp $u 'msDS-SupportedEncryptionTypes'
            allowed_to_delegate_to = ConvertTo-ADSStringArray (Get-ADSProp $u 'msDS-AllowedToDelegateTo')
            rbcd_principals        = Get-ADSSidsFromSecurityDescriptor (Get-ADSProp $u 'msDS-AllowedToActOnBehalfOfOtherIdentity')
            primary_group_id       = Get-ADSProp $u 'primaryGroupID'
            sid_history            = @(@(Get-ADSProp $u 'sIDHistory') | Where-Object { $_ } | ForEach-Object { $_.Value })
            sensitive_attributes   = $sensitive
            upn                    = Get-ADSProp $u 'userPrincipalName'
            mail                   = Get-ADSProp $u 'mail'
            script_path            = Get-ADSProp $u 'scriptPath'
        })
    }
    return [ordered]@{ users = $users.ToArray(); __count = $users.Count }
}

function Get-ADSComputers {
    $lapsLegacy = Test-ADSSchemaAttribute 'ms-Mcs-AdmPwdExpirationTime'
    $lapsWindows = Test-ADSSchemaAttribute 'msLAPS-PasswordExpirationTime'
    $props = @('userAccountControl', 'operatingSystem', 'operatingSystemVersion', 'lastLogonTimestamp', 'pwdLastSet', 'dNSHostName',
        'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'primaryGroupID', 'mS-DS-CreatorSID')
    if ($lapsLegacy) { $props += 'ms-Mcs-AdmPwdExpirationTime' }
    if ($lapsWindows) { $props += 'msLAPS-PasswordExpirationTime' }
    $list = New-Object System.Collections.ArrayList
    Get-ADComputer @script:ADParams -Filter * -Properties $props -ResultPageSize 1000 | ForEach-Object {
        $c = $_
        # Computers joined by a user (MachineAccountQuota) carry mS-DS-CreatorSID: read their owner too
        $creator = Get-ADSProp $c 'mS-DS-CreatorSID'
        $creatorSid = if ($creator) { [string]$creator.Value } else { $null }
        $owner = $null
        if ($creatorSid) {
            try { $owner = (Get-ADComputer @script:ADParams -Identity $c.DistinguishedName -Properties nTSecurityDescriptor).nTSecurityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
            catch { Write-ADSWarning "Propriétaire de $($c.Name) : $($_.Exception.Message)" }
        }
        [void]$list.Add([ordered]@{
            name                   = $c.Name
            sam                    = $c.SamAccountName
            dn                     = $c.DistinguishedName
            sid                    = $c.SID.Value
            enabled                = [bool]$c.Enabled
            uac                    = [int](Get-ADSProp $c 'userAccountControl')
            dns_hostname           = Get-ADSProp $c 'dNSHostName'
            os                     = Get-ADSProp $c 'operatingSystem'
            os_version             = Get-ADSProp $c 'operatingSystemVersion'
            last_logon             = ConvertTo-ADSDate (Get-ADSProp $c 'lastLogonTimestamp')
            pwd_last_set           = ConvertTo-ADSDate (Get-ADSProp $c 'pwdLastSet')
            spns                   = ConvertTo-ADSStringArray (Get-ADSProp $c 'servicePrincipalName')
            allowed_to_delegate_to = ConvertTo-ADSStringArray (Get-ADSProp $c 'msDS-AllowedToDelegateTo')
            rbcd_principals        = Get-ADSSidsFromSecurityDescriptor (Get-ADSProp $c 'msDS-AllowedToActOnBehalfOfOtherIdentity')
            primary_group_id       = Get-ADSProp $c 'primaryGroupID'
            laps_legacy            = if ($lapsLegacy) { $null -ne (Get-ADSProp $c 'ms-Mcs-AdmPwdExpirationTime') } else { $false }
            laps_windows           = if ($lapsWindows) { $null -ne (Get-ADSProp $c 'msLAPS-PasswordExpirationTime') } else { $false }
            creator_sid            = $creatorSid
            owner_sid              = $owner
        })
    }
    return [ordered]@{ computers = $list.ToArray(); __count = $list.Count }
}

function Get-ADSServiceAccounts {
    $list = @(Get-ADServiceAccount @script:ADParams -Filter * -Properties objectClass, userAccountControl, 'msDS-AllowedToDelegateTo', 'msDS-GroupMSAMembership' | ForEach-Object {
        $kind = switch ($_.ObjectClass) { 'msDS-GroupManagedServiceAccount' { 'gmsa' } 'msDS-DelegatedManagedServiceAccount' { 'dmsa' } default { 'msa' } }
        [ordered]@{
            name                   = $_.Name
            dn                     = $_.DistinguishedName
            sid                    = $_.SID.Value
            kind                   = $kind
            enabled                = [bool]$_.Enabled
            uac                    = Get-ADSProp $_ 'userAccountControl'
            allowed_to_delegate_to = ConvertTo-ADSStringArray (Get-ADSProp $_ 'msDS-AllowedToDelegateTo')
            password_readers       = Get-ADSSidsFromSecurityDescriptor (Get-ADSProp $_ 'msDS-GroupMSAMembership')
        }
    })
    return [ordered]@{ service_accounts = $list; __count = $list.Count }
}
