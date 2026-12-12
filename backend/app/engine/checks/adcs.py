"""H. Services de certificats Active Directory (ADCS) : modèles de certificats et autorités d'entreprise.

Detection follows the published "Certified Pre-Owned" escalation classes (ESC1-ESC4, ESC9) as far as
they can be decided from the directory alone. CA-side settings (EditFlags / ESC6, web enrollment / ESC8)
need access to the CA server: those checks are declared but not implemented.
"""
from __future__ import annotations

from ...collector.snapshot import CertTemplate
from ...powershell.literals import comment_safe, q
from ...powershell.templates import wrap
from ..base import AnalysisContext, Check, CheckOutcome, NotImplementedCheck, ObjectFinding, RemediationStep
from ..registry import register
from ._common import manual_step
from .permissions import ace_obj, applies_to_object, dangerous_reason, remove_ace_step

ADCS_CMD = ("Get-ADObject -SearchBase 'CN=Certificate Templates,CN=Public Key Services,CN=Services,<Configuration>' "
            "-Properties msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-RA-Signature, pKIExtendedKeyUsage + DACL")
CA_CMD = "Get-ADObject -SearchBase 'CN=Enrollment Services,CN=Public Key Services,CN=Services,<Configuration>' -Properties certificateTemplates, cACertificate"
REF_TEMPLATES = {"title": "Certificate template concepts / security (Microsoft Learn)",
                 "url": "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"}
REF_FLAGS = {"title": "MS-CRTD: Certificate Templates Structure (Microsoft Learn)",
             "url": "https://learn.microsoft.com/openspecs/windows_protocols/ms-crtd/4c6950e4-1dc2-4ae3-98c3-b8919bb73822"}
REF_ESC = {"title": "Certified Pre-Owned: Abusing Active Directory Certificate Services (SpecterOps)",
           "url": "https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf"}

# MS-CRTD flag values
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1          # msPKI-Certificate-Name-Flag
CT_FLAG_PEND_ALL_REQUESTS = 0x2                  # msPKI-Enrollment-Flag: CA certificate manager approval
CT_FLAG_NO_SECURITY_EXTENSION = 0x80000          # msPKI-Enrollment-Flag: no szOID_NTDS_CA_SECURITY_EXT (ESC9)

EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_PKINIT = "1.3.6.1.5.2.3.4"
EKU_SMARTCARD = "1.3.6.1.4.1.311.20.2.2"
EKU_ANY = "2.5.29.37.0"
EKU_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
AUTH_EKUS = {EKU_CLIENT_AUTH, EKU_PKINIT, EKU_SMARTCARD, EKU_ANY}

ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
EMPTY_GUID = "00000000-0000-0000-0000-000000000000"


def u32(v: int | None) -> int:
    return (v or 0) & 0xFFFFFFFF


def to_signed32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def ekus(t: CertTemplate) -> set[str]:
    return set(t.ekus) | set(t.application_policies)


def allows_auth(t: CertTemplate) -> bool:
    e = ekus(t)
    return not e or bool(e & AUTH_EKUS)


def unrestricted_issuance(t: CertTemplate) -> bool:
    return not (u32(t.enrollment_flag) & CT_FLAG_PEND_ALL_REQUESTS) and not (t.ra_signature or 0) > 0


def low_priv_enrollers(ctx: AnalysisContext, t: CertTemplate) -> list[str]:
    """Non-privileged principals allowed to enroll (Enroll / AutoEnroll / all extended rights / GenericAll)."""
    if not t.acl:
        return []
    out = []
    for ace in t.acl.aces:
        if ace.type != "Allow" or ace.trustee_sid in ctx.privileged_sids or not applies_to_object(ace):
            continue
        rights = {r.strip() for r in ace.rights.split(",")}
        ot = (ace.object_type or EMPTY_GUID).lower()
        if "GenericAll" in rights or ("ExtendedRight" in rights and ot in (ENROLL, AUTOENROLL, EMPTY_GUID)):
            label = ace.trustee or ctx.broad_principal_name(ace.trustee_sid) or ace.trustee_sid
            if label not in out:
                out.append(label)
    return out


def template_obj(t: CertTemplate, attribute: str, current, recommended, enrollers: list[str], **details) -> ObjectFinding:
    return ObjectFinding(name=t.name, object_type="certificateTemplate", distinguished_name=t.dn, attribute=attribute,
                         current_value=current, recommended_value=recommended,
                         details={"display_name": t.display_name, "schema_version": t.schema_version, "published_by": t.published_by,
                                  "enrollers": enrollers, "name_flag": t.name_flag, "enrollment_flag": t.enrollment_flag,
                                  "ra_signature": t.ra_signature, "ekus": sorted(ekus(t)), **details})


def template_flag_step(check_id: str, obj: ObjectFinding, *, attribute: str, old: int, new: int, title: str, why: str,
                       prerequisites: list[str]) -> RemediationStep:
    """Change one integer flag attribute of a certificate template (configuration partition), with exact rollback."""
    if (obj.details.get("schema_version") or 1) < 2:
        body = f"""
# Modèle de version 1 ({comment_safe(obj.name)}) : non modifiable. Le dupliquer (version ≥ 2) dans la console « Modèles de certificats »,
# appliquer la correction sur la copie, publier la copie sur l'autorité, puis retirer la publication du modèle d'origine.
Get-ADObject -Identity {q(obj.distinguished_name or '', 'dn')} -Properties {attribute}, msPKI-Template-Schema-Version
"""
        return manual_step(check_id, title, obj.distinguished_name or obj.name, body, risk="medium", prerequisites=prerequisites,
                           explanation=[{"command": "Get-ADObject", "explanation": "Affiche l'état du modèle v1 avant sa duplication."}])
    dn = q(obj.distinguished_name or "", "dn")
    attr = q(attribute, "attribute")
    old_s, new_s = to_signed32(old), to_signed32(new)
    cap = f"(Get-ADObject -Server $Server -Identity $Identity -Properties $Attr).$Attr"
    body = f"""
$Identity = {dn}
$Attr = {attr}
$ADS.before = {cap}
if ([int64]$ADS.before -ne {old_s}) {{ throw 'Le modèle a changé depuis la collecte : relancer un audit avant correction.' }}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ $Attr = {new_s} }}
$ADS.after = {cap}
$ADS.compliant = ([int64]$ADS.after -eq {new_s})
"""
    rollback = f"""
$Identity = {dn}
$Attr = {attr}
Set-ADObject -Server $Server -Identity $Identity -Replace @{{ $Attr = {old_s} }}
$ADS.after = {cap}
$ADS.compliant = ([int64]$ADS.after -eq {old_s})
"""
    verify = f"""
$Identity = {dn}
$Attr = {attr}
$ADS.after = {cap}
$ADS.compliant = ([int64]$ADS.after -eq {new_s})
"""
    target = obj.distinguished_name or obj.name
    return RemediationStep(
        title=title, risk="medium",
        prerequisites=prerequisites + ["Modification de la partition de configuration : droits d'administration de l'entreprise (ou délégation sur les modèles) requis.",
                                       "Les autorités appliquent le modèle modifié aux nouvelles demandes après réplication et rafraîchissement de leur cache."],
        script=wrap("remediation", check_id, title, target, body),
        rollback_script=wrap("rollback", check_id, "Rollback: " + title, target, rollback),
        verification_script=wrap("verification", check_id, "Verify: " + title, target, verify),
        explanation=[{"command": f"Get-ADObject -Properties {attribute}", "explanation": "Relit la valeur et refuse de continuer si le modèle a changé depuis l'audit."},
                     {"command": f"Set-ADObject -Replace @{{ {attribute} = {new_s} }}", "explanation": why},
                     {"command": f"Set-ADObject -Replace @{{ {attribute} = {old_s} }} (rollback)", "explanation": "Le retour arrière restaure la valeur exacte relevée."}],
        changes=[{"object": target, "attribute": attribute, "before": f"0x{u32(old):X}", "after": f"0x{u32(new):X}"}])


def approval_step(check_id: str, obj: ObjectFinding, why_extra: str) -> RemediationStep:
    old = int(obj.details.get("enrollment_flag") or 0)
    return template_flag_step(
        check_id, obj, attribute="msPKI-Enrollment-Flag", old=old, new=u32(old) | CT_FLAG_PEND_ALL_REQUESTS,
        title=f"Exiger l'approbation d'un gestionnaire de certificats pour le modèle {obj.name}",
        why="Active CT_FLAG_PEND_ALL_REQUESTS (0x2) : chaque demande reste en attente jusqu'à validation par un gestionnaire de certificats. " + why_extra,
        prerequisites=["Alternative souvent préférable : restreindre les droits d'inscription du modèle à un groupe dédié, "
                       "ou corriger le paramètre en cause dans la console « Modèles de certificats ».",
                       "Prévenir les utilisateurs du modèle : leurs demandes passeront en attente d'approbation."])


class _TemplateCheck(Check):
    category = "adcs"
    requires = ("adcs",)
    collection_commands = [ADCS_CMD, CA_CMD]
    references = [REF_TEMPLATES, REF_FLAGS, REF_ESC]
    regression_risk = "Moyen : les demandes de certificats légitimes basées sur ce modèle peuvent être bloquées ou passer en attente."

    def vulnerable(self, ctx, t: CertTemplate) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def describe(self, t: CertTemplate) -> tuple[str, str, str]:  # attribute, current, recommended
        raise NotImplementedError

    def evaluate(self, ctx):
        if not ctx.snapshot.cert_authorities:
            return CheckOutcome("pass", message="Aucune autorité de certification d'entreprise dans la forêt.")
        objs = []
        for t in ctx.snapshot.cert_templates:
            if not t.published_by or not unrestricted_issuance(t):
                continue
            enrollers = low_priv_enrollers(ctx, t)
            if enrollers and self.vulnerable(ctx, t):
                attr, cur, rec = self.describe(t)
                objs.append(template_obj(t, attr, cur, rec, enrollers))
        return CheckOutcome("fail" if objs else "pass", objs,
                            evidence={"published_templates": sorted({n for ca in ctx.snapshot.cert_authorities for n in ca.templates})})

    def remediation(self, obj, ctx):
        return approval_step(self.id, obj, "")


@register
class Esc1(_TemplateCheck):
    id = "ADS-PKI-001"
    title = "Modèle de certificat permettant d'usurper n'importe quel compte (ESC1)"
    severity = "critical"
    description = ("Modèle publié, utilisable pour s'authentifier, où le demandeur fournit lui-même le nom du sujet, "
                   "sans approbation ni signature requise, et ouvert à des comptes non privilégiés.")
    technical_details = ("msPKI-Certificate-Name-Flag & 0x1 (ENROLLEE_SUPPLIES_SUBJECT) + EKU d'authentification (Client Authentication, PKINIT, "
                         "Smart Card Logon, Any Purpose ou aucun EKU) + pas de CT_FLAG_PEND_ALL_REQUESTS ni de msPKI-RA-Signature. "
                         "Le demandeur place l'UPN d'un administrateur dans le SAN : le certificat obtenu permet d'ouvrir une session Kerberos (PKINIT) sous son identité.")
    risk = "N'importe quel utilisateur autorisé à s'inscrire obtient un certificat au nom d'un administrateur du domaine."
    business_risk = "Compromission immédiate et persistante du domaine (le certificat reste valide après changement de mot de passe)."
    detection = "Modèle publié ET ENROLLEE_SUPPLIES_SUBJECT ET EKU d'authentification (ou aucun) ET émission sans approbation ni signature ET droit Enroll pour un principal non privilégié."
    recommendation = ("Retirer « Fournir dans la demande » (nom du sujet construit depuis l'annuaire), ou restreindre l'inscription à un groupe dédié, "
                      "ou exiger l'approbation d'un gestionnaire de certificats.")
    validation_procedure = "Le modèle n'est plus publié, ou ENROLLEE_SUPPLIES_SUBJECT est absent, ou l'approbation est exigée, ou seuls des comptes privilégiés peuvent s'inscrire."

    def vulnerable(self, ctx, t):
        return bool(u32(t.name_flag) & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) and allows_auth(t)

    def describe(self, t):
        return "msPKI-Certificate-Name-Flag", f"0x{u32(t.name_flag):X} (ENROLLEE_SUPPLIES_SUBJECT)", "sujet construit depuis l'annuaire ou approbation requise"

    def remediation(self, obj, ctx):
        return approval_step(self.id, obj, "Un gestionnaire peut alors refuser toute demande portant un sujet usurpé.")


@register
class Esc2(_TemplateCheck):
    id = "ADS-PKI-002"
    title = "Modèle de certificat « tout usage » ouvert aux utilisateurs (ESC2)"
    severity = "high"
    description = "Modèle publié avec l'EKU Any Purpose ou sans aucun EKU, émis sans approbation à des comptes non privilégiés."
    technical_details = ("Un certificat Any Purpose (2.5.29.37.0) ou sans EKU est accepté pour tous les usages : authentification client, "
                         "agent d'inscription, voire signature de certificats (sans EKU) selon les applications.")
    risk = "Certificat utilisable pour s'authentifier ou demander des certificats au nom d'autres utilisateurs."
    business_risk = "Escalade de privilèges dans le domaine."
    detection = "Modèle publié ET (EKU Any Purpose OU aucun EKU) ET émission sans approbation ni signature ET droit Enroll pour un principal non privilégié."
    recommendation = "Définir des EKU explicites et limités, ou restreindre l'inscription, ou exiger l'approbation."
    validation_procedure = "Le modèle porte des EKU explicites, ou l'inscription est restreinte, ou l'approbation est exigée."

    def vulnerable(self, ctx, t):
        e = ekus(t)
        return not e or EKU_ANY in e

    def describe(self, t):
        e = ekus(t)
        return "pKIExtendedKeyUsage", "aucun EKU" if not e else "Any Purpose (2.5.29.37.0)", "EKU explicites limités au besoin"


@register
class Esc3(_TemplateCheck):
    id = "ADS-PKI-003"
    title = "Modèle « agent d'inscription » ouvert aux utilisateurs (ESC3)"
    severity = "high"
    description = "Modèle publié portant l'EKU Certificate Request Agent, émis sans approbation à des comptes non privilégiés."
    technical_details = ("Un certificat d'agent d'inscription (1.3.6.1.4.1.311.20.2.1) permet de demander des certificats au nom d'autres "
                         "utilisateurs sur les modèles qui acceptent les agents, si aucune restriction d'agent n'est configurée sur l'autorité.")
    risk = "Obtention de certificats d'authentification au nom d'administrateurs."
    business_risk = "Compromission du domaine."
    detection = "Modèle publié ET EKU Certificate Request Agent ET émission sans approbation ni signature ET droit Enroll pour un principal non privilégié."
    recommendation = "Réserver ce modèle à un groupe d'agents dédié, exiger l'approbation et configurer les restrictions d'agents d'inscription sur l'autorité."
    validation_procedure = "Seuls des comptes d'agents désignés peuvent s'inscrire, ou l'approbation est exigée."

    def vulnerable(self, ctx, t):
        return EKU_REQUEST_AGENT in ekus(t)

    def describe(self, t):
        return "pKIExtendedKeyUsage", "Certificate Request Agent", "inscription réservée aux agents désignés"


@register
class NoSecurityExtension(_TemplateCheck):
    id = "ADS-PKI-005"
    title = "Modèle d'authentification sans extension de sécurité (ESC9)"
    severity = "medium"
    description = "Modèle publié d'authentification portant CT_FLAG_NO_SECURITY_EXTENSION, émis sans approbation à des comptes non privilégiés."
    technical_details = ("msPKI-Enrollment-Flag & 0x80000 : le certificat n'embarque pas l'extension szOID_NTDS_CA_SECURITY_EXT (SID du demandeur) "
                         "introduite par KB5014754. Le contrôleur de domaine ne peut alors lier fortement le certificat au compte.")
    risk = "Usurpation d'identité par manipulation de l'UPN d'un compte contrôlé (mappage faible du certificat)."
    business_risk = "Escalade de privilèges dans le domaine."
    detection = "Modèle publié ET msPKI-Enrollment-Flag & 0x80000 ET EKU d'authentification ET émission sans approbation ET droit Enroll pour un principal non privilégié."
    recommendation = "Retirer le drapeau CT_FLAG_NO_SECURITY_EXTENSION et passer les DC en mode de liaison forte des certificats (StrongCertificateBindingEnforcement = 2)."
    references = _TemplateCheck.references + [{"title": "KB5014754: Certificate-based authentication changes on Windows domain controllers (Microsoft)",
                                               "url": "https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16"}]
    regression_risk = "Faible : l'extension de sécurité est attendue par défaut sur les autorités à jour."
    validation_procedure = "msPKI-Enrollment-Flag & 0x80000 = 0."

    def vulnerable(self, ctx, t):
        return bool(u32(t.enrollment_flag) & CT_FLAG_NO_SECURITY_EXTENSION) and allows_auth(t)

    def describe(self, t):
        return "msPKI-Enrollment-Flag", f"0x{u32(t.enrollment_flag):X} (NO_SECURITY_EXTENSION)", "drapeau 0x80000 absent"

    def remediation(self, obj, ctx):
        old = int(obj.details.get("enrollment_flag") or 0)
        return template_flag_step(self.id, obj, attribute="msPKI-Enrollment-Flag", old=old, new=u32(old) & ~CT_FLAG_NO_SECURITY_EXTENSION,
                                  title=f"Réintégrer l'extension de sécurité dans le modèle {obj.name}",
                                  why="Retire CT_FLAG_NO_SECURITY_EXTENSION (0x80000) : les certificats émis contiendront le SID du demandeur.",
                                  prerequisites=["Vérifier qu'aucune application tierce n'exige des certificats sans cette extension."])


@register
class Esc4(Check):
    id = "ADS-PKI-004"
    title = "Modèle de certificat modifiable par des comptes non privilégiés (ESC4)"
    category = "adcs"
    severity = "high"
    description = "La DACL d'un modèle de certificat accorde un droit de modification (contrôle total, écriture, WriteDacl, WriteOwner) à un principal non privilégié."
    technical_details = ("Un droit d'écriture sur pKICertificateTemplate permet de rendre le modèle vulnérable (ajout d'ENROLLEE_SUPPLIES_SUBJECT, "
                         "d'un EKU d'authentification, suppression de l'approbation), d'obtenir un certificat d'administrateur puis de restaurer le modèle. "
                         "Limite : les écritures ciblées sur un attribut précis du modèle ne sont pas encore analysées.")
    risk = "Transformation d'un modèle en modèle ESC1 par un attaquant, puis usurpation d'un administrateur."
    business_risk = "Compromission du domaine."
    detection = "ACE Allow GenericAll, GenericWrite, WriteDacl, WriteOwner ou WriteProperty (tous attributs) pour un principal non privilégié, sur un modèle publié ou non."
    recommendation = "Supprimer ces ACE ; seuls les administrateurs de l'entreprise doivent pouvoir modifier les modèles."
    references = [REF_TEMPLATES, REF_ESC]
    requires = ("adcs",)
    collection_commands = [ADCS_CMD]
    regression_risk = "Faible, sauf délégation documentée de la gestion des modèles."
    validation_procedure = "Plus aucune ACE d'écriture pour un principal non privilégié sur le modèle."

    def evaluate(self, ctx):
        objs = []
        for t in ctx.snapshot.cert_templates:
            if not t.acl:
                continue
            for ace in t.acl.aces:
                if ace.trustee_sid in ctx.privileged_sids or not applies_to_object(ace):
                    continue
                reason = dangerous_reason(ace, "certtemplate")
                if reason and not reason.startswith("ExtendedRight"):
                    objs.append(ace_obj(t.acl, ace, reason, ctx, published_by=t.published_by))
        sev = "critical" if any(o.details.get("published_by") and o.details.get("broad_principal") for o in objs) else None
        return CheckOutcome("fail" if objs else "pass", objs, severity_override=sev)

    def remediation(self, obj, ctx):
        return remove_ace_step(self.id, obj)


WEAK_SIGNATURES = {"1.2.840.113549.1.1.2": "md2RSA", "1.2.840.113549.1.1.3": "md4RSA", "1.2.840.113549.1.1.4": "md5RSA",
                   "1.2.840.113549.1.1.5": "sha1RSA", "1.2.840.10040.4.3": "sha1DSA", "1.2.840.10045.4.1": "sha1ECDSA"}
BROKEN_SIGNATURES = {"1.2.840.113549.1.1.2", "1.2.840.113549.1.1.3", "1.2.840.113549.1.1.4"}


@register
class WeakCaCertificates(Check):
    id = "ADS-PKI-006"
    title = "Certificats d'autorité utilisant une cryptographie faible"
    category = "adcs"
    severity = "medium"
    description = ("Certificat encore valide d'une autorité d'entreprise, d'une racine de confiance, d'une autorité intermédiaire (AIA) ou du magasin NTAuth, "
                   "signé en MD2/MD4/MD5/SHA-1, ou porteur d'une clé RSA de moins de 2048 bits, d'un exposant RSA faible ou d'une clé DSA.")
    technical_details = ("Les certificats émis héritent de la confiance accordée à l'autorité. Des collisions SHA-1 et MD5 sont pratiques, "
                         "et une clé RSA de 1024 bits est à portée d'attaquants dotés de moyens importants.")
    risk = "Falsification de certificats rattachés à l'autorité (usurpation de serveurs ou d'utilisateurs)."
    business_risk = "Perte de confiance dans toute la PKI interne."
    detection = "Certificat non expiré (autorités, racines, AIA, NTAuth) signé en MD2/MD4/MD5/SHA-1, ou clé RSA < 2048 bits, exposant RSA < 65537, ou clé DSA."
    recommendation = "Renouveler l'autorité avec une nouvelle clé RSA ≥ 3072 bits (ou ECC) et une signature SHA-256 minimum, puis réémettre les certificats."
    references = [{"title": "Renew a certification authority certificate (Microsoft Learn)",
                   "url": "https://learn.microsoft.com/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/renew-ca-certificate"}]
    requires = ("adcs",)
    collection_commands = [CA_CMD + " ; X509Certificate2 (algorithme de signature, taille de clé)"]
    regression_risk = "Moyen : le renouvellement d'une autorité se planifie (publication de la nouvelle chaîne, AIA/CDP)."
    validation_procedure = "Le certificat actif de l'autorité est signé en SHA-256+ avec une clé ≥ 2048 bits."

    STORE_LABEL = {"root": "racine de confiance", "aia": "autorité intermédiaire (AIA)", "ntauth": "NTAuth (connexion par certificat)"}

    def evaluate(self, ctx):
        sources = [(ca.name, ca.dn, "autorité d'entreprise", ca.dns_hostname, ca.certificates) for ca in ctx.snapshot.cert_authorities]
        sources += [(st.name, st.dn, self.STORE_LABEL.get(st.kind, st.kind), None, st.certificates) for st in ctx.snapshot.cert_stores]
        if not sources:
            return CheckOutcome("pass", message="Aucune autorité de certification d'entreprise ni certificat publié dans la forêt.")
        objs, broken, seen = [], False, set()
        for name, dn, label, host, certs in sources:
            for c in certs:
                if c.not_after and ctx.days_since(c.not_after) is not None and ctx.days_since(c.not_after) > 0:
                    continue  # expired
                problems = []
                if c.signature_oid in WEAK_SIGNATURES:
                    problems.append(f"signature {WEAK_SIGNATURES[c.signature_oid]}")
                    broken |= c.signature_oid in BROKEN_SIGNATURES
                alg = (c.key_algorithm or "").upper()
                if alg == "RSA" and c.key_size and c.key_size < 2048:
                    problems.append(f"clé RSA {c.key_size} bits")
                    broken |= c.key_size < 1024
                if alg == "RSA" and c.key_exponent is not None and c.key_exponent < 65537:
                    problems.append(f"exposant public RSA faible ({c.key_exponent})")
                    broken = True
                if alg == "DSA":
                    problems.append("clé DSA")
                key = (c.thumbprint or "", dn.lower())
                if problems and key not in seen:
                    seen.add(key)
                    objs.append(ObjectFinding(name=name, object_type="certificate", distinguished_name=dn,
                                              attribute=f"cACertificate ({label})", current_value=", ".join(problems),
                                              recommended_value="SHA-256+ et RSA ≥ 2048 bits (exposant 65537) ou ECC",
                                              details={"subject": c.subject, "thumbprint": c.thumbprint, "not_after": c.not_after,
                                                       "dns_hostname": host, "store": label}))
        return CheckOutcome("fail" if objs else "pass", objs, severity_override="high" if broken else None)

    def remediation(self, obj, ctx):
        body = f"""
# Sur le serveur de l'autorité {comment_safe(obj.name)} ({comment_safe(str(obj.details.get('dns_hostname') or ''))}) :
# 1. Définir dans %windir%\\CAPolicy.inf : [certsrv_server] RenewalKeyLength=4096 et AlternateSignatureAlgorithm=0, HashAlgorithm=SHA256
# 2. Renouveler le certificat de l'autorité avec une NOUVELLE clé :
#      certutil -renewCert ReuseKeys:no
# 3. Publier la nouvelle chaîne (AIA/CDP), surveiller la distribution, puis réémettre les certificats émis sous l'ancienne clé.
Get-ADObject -Identity {q(obj.distinguished_name or '', 'dn')} -Properties cACertificate, dNSHostName
"""
        return manual_step(self.id, f"Renouveler l'autorité {obj.name} avec une cryptographie robuste", obj.distinguished_name or obj.name, body,
                           risk="high", prerequisites=["Plan de renouvellement de la PKI validé (impact sur toutes les chaînes de confiance)."],
                           explanation=[{"command": "certutil -renewCert ReuseKeys:no (procédure)", "explanation": "Génère une nouvelle paire de clés pour l'autorité."}])


@register
class Esc6NotImplemented(NotImplementedCheck):
    id = "ADS-PKI-007"
    title = "Autorité acceptant des noms alternatifs arbitraires (EDITF_ATTRIBUTESUBJECTALTNAME2, ESC6)"
    category = "adcs"
    severity = "critical"
    description = "Nécessite la lecture de la configuration de l'autorité (registre PolicyModules\\EditFlags sur le serveur CA), non collectée dans cette version."
    requires = ("adcs",)


@register
class Esc8NotImplemented(NotImplementedCheck):
    id = "ADS-PKI-008"
    title = "Inscription web ADCS en HTTP / NTLM relayable (ESC8)"
    category = "adcs"
    severity = "high"
    description = "Nécessite de sonder les points d'inscription web (certsrv, CES) des serveurs de l'autorité, non réalisé dans cette version."
    requires = ("adcs",)
