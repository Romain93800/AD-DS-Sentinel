<#
.SYNOPSIS  Module "adcs": enterprise CAs and certificate templates (Active Directory Certificate Services).
.DESCRIPTION
    Reads, from the configuration partition (CN=Public Key Services,CN=Services,<Configuration>):
    - pKIEnrollmentService objects: CA name, host, published templates, CA certificates
      (signature algorithm, key size, expiry - decoded with X509Certificate2, never stored raw);
    - pKICertificateTemplate objects: flags, EKUs, required signatures and DACL (Get-ADSObjectAcl, Acl.ps1).
.NOTES     Read-only: Get-ADRootDSE, Get-ADObject, DirectoryEntry.ObjectSecurity (read).
           CA-side settings (EditFlags, web enrollment) require access to the CA server and are not collected.
#>

function Get-ADSAdcs {
    $config = (Get-ADRootDSE @script:ADParams).configurationNamingContext
    $pks = "CN=Public Key Services,CN=Services,$config"
    $server = if ($script:ADParams.ContainsKey('Server')) { $script:ADParams.Server } else { (Get-ADDomain @script:ADParams).PDCEmulator }

    $services = @()
    try {
        $services = @(Get-ADObject @script:ADParams -SearchBase "CN=Enrollment Services,$pks" -LDAPFilter '(objectClass=pKIEnrollmentService)' `
                -Properties dNSHostName, certificateTemplates, cACertificate -ErrorAction Stop)
    } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        $services = @()   # no enterprise PKI in this forest
    }
    $published = @{}
    $cas = @(foreach ($ca in $services) {
        $tpl = ConvertTo-ADSStringArray (Get-ADSProp $ca 'certificateTemplates')
        foreach ($t in $tpl) {
            if (-not $published.ContainsKey($t)) { $published[$t] = New-Object System.Collections.ArrayList }
            [void]$published[$t].Add($ca.Name)
        }
        $certs = @(foreach ($raw in @(Get-ADSProp $ca 'cACertificate')) {
            if (-not $raw) { continue }
            try {
                $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$raw)
                $size = $null
                try { $size = $c.PublicKey.Key.KeySize } catch { $size = $null }
                [ordered]@{ subject = $c.Subject; thumbprint = $c.Thumbprint; signature_algorithm = $c.SignatureAlgorithm.FriendlyName
                    signature_oid = $c.SignatureAlgorithm.Value; key_algorithm = $c.PublicKey.Oid.FriendlyName; key_size = $size
                    not_after = $c.NotAfter.ToUniversalTime().ToString('o') }
            } catch { Write-ADSWarning "Certificat de l'autorité $($ca.Name) illisible : $($_.Exception.Message)" }
        })
        [ordered]@{ name = $ca.Name; dn = $ca.DistinguishedName; dns_hostname = Get-ADSProp $ca 'dNSHostName'; templates = $tpl; certificates = $certs }
    })

    $templates = @()
    try {
        $props = @('displayName', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'pKIExtendedKeyUsage',
            'msPKI-Certificate-Application-Policy', 'msPKI-Template-Schema-Version')
        $templates = @(Get-ADObject @script:ADParams -SearchBase "CN=Certificate Templates,$pks" -LDAPFilter '(objectClass=pKICertificateTemplate)' `
                -Properties $props -ErrorAction Stop | ForEach-Object {
            $t = $_
            $acl = $null
            try { $acl = Get-ADSObjectAcl -Dn $t.DistinguishedName -Type 'certtemplate' -Name $t.Name -Server $server }
            catch { Write-ADSWarning "ACL du modèle $($t.Name) : $($_.Exception.Message)" }
            [ordered]@{
                name                 = $t.Name
                display_name         = Get-ADSProp $t 'displayName'
                dn                   = $t.DistinguishedName
                schema_version       = Get-ADSProp $t 'msPKI-Template-Schema-Version'
                name_flag            = Get-ADSProp $t 'msPKI-Certificate-Name-Flag'
                enrollment_flag      = Get-ADSProp $t 'msPKI-Enrollment-Flag'
                ra_signature         = Get-ADSProp $t 'msPKI-RA-Signature'
                ekus                 = ConvertTo-ADSStringArray (Get-ADSProp $t 'pKIExtendedKeyUsage')
                application_policies = ConvertTo-ADSStringArray (Get-ADSProp $t 'msPKI-Certificate-Application-Policy')
                published_by         = @(if ($published.ContainsKey($t.Name)) { $published[$t.Name].ToArray() })
                acl                  = $acl
            }
        })
    } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        $templates = @()
    }
    return [ordered]@{ cert_authorities = $cas; cert_templates = $templates; __count = $cas.Count }
}
