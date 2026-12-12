<#
.SYNOPSIS  Modules "ous", "gpos", "gpo_settings", "gpp".
.NOTES     Read-only: Get-ADOrganizationalUnit, Get-ADObject, Get-GPO, Get-GPPermission, SYSVOL file reads.
           GPP: only the location of cpassword attributes is recorded, NEVER their value.
           gpo_settings: raw bytes (base64) of GptTmpl.inf and Machine\Registry.pol, parsed by the backend.
#>

function ConvertFrom-ADSGpLink {
    <# "[LDAP://cn={GUID},cn=policies,...;0][...]" -> list of @{ gpo_id; enabled; enforced } #>
    param([string]$GpLink)
    $out = @()
    if (-not $GpLink) { return ,$out }
    foreach ($m in [regex]::Matches($GpLink, '\[LDAP://[cC][nN]=(\{[0-9A-Fa-f-]{36}\})[^;]*;(\d+)\]')) {
        $flag = [int]$m.Groups[2].Value
        $out += [ordered]@{ gpo_id = $m.Groups[1].Value.Trim('{}').ToLower(); enabled = -not ($flag -band 1); enforced = [bool]($flag -band 2) }
    }
    return ,$out
}

function Get-ADSGpLinkTargets {
    <# All objects carrying a gPLink: domain head, OUs, sites #>
    $d = Get-ADDomain @script:ADParams
    $config = (Get-ADRootDSE @script:ADParams).configurationNamingContext
    $objs = @(Get-ADObject @script:ADParams -LDAPFilter '(gPLink=*)' -SearchBase $d.DistinguishedName -Properties gPLink, gPOptions)
    try { $objs += @(Get-ADObject @script:ADParams -LDAPFilter '(&(objectClass=site)(gPLink=*))' -SearchBase "CN=Sites,$config" -Properties gPLink, gPOptions) }
    catch { Write-ADSWarning "gPLink des sites : $($_.Exception.Message)" }
    return $objs
}

function Get-ADSOrganizationalUnits {
    $list = @(Get-ADOrganizationalUnit @script:ADParams -Filter * -Properties gPLink, gPOptions | ForEach-Object {
        $ou = $_
        [ordered]@{ name = $ou.Name; dn = $ou.DistinguishedName; block_inheritance = ([int](Get-ADSProp $ou 'gPOptions') -band 1) -eq 1
            links = @(ConvertFrom-ADSGpLink (Get-ADSProp $ou 'gPLink') | ForEach-Object { [ordered]@{ gpo_id = $_.gpo_id; enabled = $_.enabled; enforced = $_.enforced } }) }
    })
    return [ordered]@{ ous = $list; __count = $list.Count }
}

function Get-ADSGpos {
    $d = Get-ADDomain @script:ADParams
    $links = @{}
    foreach ($t in Get-ADSGpLinkTargets) {
        foreach ($l in ConvertFrom-ADSGpLink (Get-ADSProp $t 'gPLink')) {
            if (-not $links.ContainsKey($l.gpo_id)) { $links[$l.gpo_id] = New-Object System.Collections.ArrayList }
            [void]$links[$l.gpo_id].Add([ordered]@{ target_dn = $t.DistinguishedName; enabled = $l.enabled; enforced = $l.enforced })
        }
    }
    $gpos = New-Object System.Collections.ArrayList
    $hasGpModule = [bool](Get-Module -ListAvailable -Name GroupPolicy)
    if ($hasGpModule) {
        Import-Module GroupPolicy -ErrorAction Stop
        foreach ($g in Get-GPO -All -Domain $d.DNSRoot) {
            $id = $g.Id.ToString().ToLower()
            $perms = @()
            try {
                $perms = @(Get-GPPermission -Guid $g.Id -All -DomainName $d.DNSRoot | ForEach-Object {
                    [ordered]@{ trustee = if ($_.Trustee.Domain) { "$($_.Trustee.Domain)\$($_.Trustee.Name)" } else { $_.Trustee.Name }
                        trustee_sid = $_.Trustee.Sid.Value; trustee_type = [string]$_.Trustee.SidType
                        permission = [string]$_.Permission; inherited = [bool]$_.Inherited; denied = [bool]$_.Denied }
                })
            } catch { Write-ADSWarning "Permissions GPO $($g.DisplayName): $($_.Exception.Message)" }
            [void]$gpos.Add([ordered]@{ id = $id; name = $g.DisplayName; dn = $g.Path; status = [string]$g.GpoStatus
                    created = ConvertTo-ADSDate $g.CreationTime; modified = ConvertTo-ADSDate $g.ModificationTime
                    links = @(if ($links.ContainsKey($id)) { $links[$id].ToArray() }); permissions = $perms })
        }
    } else {
        Write-ADSWarning 'Module GroupPolicy absent : énumération LDAP sans les niveaux de permission (GPMC)'
        $flagsMap = @{ 0 = 'AllSettingsEnabled'; 1 = 'UserSettingsDisabled'; 2 = 'ComputerSettingsDisabled'; 3 = 'AllSettingsDisabled' }
        foreach ($g in Get-ADObject @script:ADParams -SearchBase "CN=Policies,CN=System,$($d.DistinguishedName)" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, flags, whenCreated, whenChanged) {
            $id = $g.Name.Trim('{}').ToLower()
            [void]$gpos.Add([ordered]@{ id = $id; name = $g.displayName; dn = $g.DistinguishedName; status = $flagsMap[[int]$g.flags]
                    created = ConvertTo-ADSDate $g.whenCreated; modified = ConvertTo-ADSDate $g.whenChanged
                    links = @(if ($links.ContainsKey($id)) { $links[$id].ToArray() }); permissions = @() })
        }
    }
    return [ordered]@{ gpos = $gpos.ToArray(); __count = $gpos.Count }
}

function Get-ADSGpoSettings {
    $d = Get-ADDomain @script:ADParams
    $root = "\\$($d.DNSRoot)\SYSVOL\$($d.DNSRoot)\Policies"
    if (-not (Test-Path -LiteralPath $root)) { throw "SYSVOL inaccessible : $root" }
    $files = [ordered]@{ gpttmpl = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'; machine_registry_pol = 'Machine\Registry.pol'
        machine_scripts = 'Machine\Scripts\scripts.ini'; machine_psscripts = 'Machine\Scripts\psscripts.ini'
        user_scripts = 'User\Scripts\scripts.ini'; user_psscripts = 'User\Scripts\psscripts.ini' }
    $list = New-Object System.Collections.ArrayList
    foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' })) {
        $entry = [ordered]@{ gpo_id = $dir.Name.Trim('{}').ToLower() }
        foreach ($k in $files.Keys) { $entry[$k] = $null }
        foreach ($k in $files.Keys) {
            $p = Join-Path $dir.FullName $files[$k]
            if (-not (Test-Path -LiteralPath $p)) { continue }
            try {
                $fi = Get-Item -LiteralPath $p -ErrorAction Stop
                if ($fi.Length -gt 1MB) { Write-ADSWarning "$p ignoré (taille $($fi.Length) octets)"; continue }
                $entry[$k] = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($p))
            } catch { Write-ADSWarning "Lecture $p : $($_.Exception.Message)" }
        }
        [void]$list.Add($entry)
    }
    return [ordered]@{ gpo_settings = $list.ToArray(); __count = $list.Count }
}

function Get-ADSGppPasswords {
    $d = Get-ADDomain @script:ADParams
    $root = "\\$($d.DNSRoot)\SYSVOL\$($d.DNSRoot)\Policies"
    if (-not (Test-Path -LiteralPath $root)) { throw "SYSVOL inaccessible : $root" }
    $names = @('Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Printers.xml', 'Drives.xml')
    $found = New-Object System.Collections.ArrayList
    Get-ChildItem -LiteralPath $root -Recurse -File -Include $names -ErrorAction SilentlyContinue | ForEach-Object {
        $file = $_.FullName
        try {
            [xml]$x = Get-Content -LiteralPath $file -Raw -ErrorAction Stop
            foreach ($node in $x.SelectNodes('//*[@cpassword]')) {
                if ([string]::IsNullOrEmpty($node.GetAttribute('cpassword'))) { continue }
                $account = @('userName', 'runAs', 'accountName', 'username') | ForEach-Object { $node.GetAttribute($_) } | Where-Object { $_ } | Select-Object -First 1
                $parent = $node.ParentNode
                $gpo = if ($file -match '\{([0-9A-Fa-f-]{36})\}') { $Matches[1].ToLower() } else { $null }
                [void]$found.Add([ordered]@{ gpo_id = $gpo; file = $file; element = $parent.Name; account_name = $account
                        changed = $parent.GetAttribute('changed') })
            }
        } catch { Write-ADSWarning "Lecture $file : $($_.Exception.Message)" }
    }
    return [ordered]@{ gpp_passwords = $found.ToArray(); __count = $found.Count }
}
