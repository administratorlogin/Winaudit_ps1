#requires -Version 5.1
<#
.SYNOPSIS
  Standalone, read-only Windows security audit. No WinAudit.exe, external
  executables, downloaded modules, or compiled C# components are used.
.DESCRIPTION
  Uses built-in PowerShell cmdlets, CIM/WMI, registry and .NET security APIs.
  Optional GroupPolicy module support is used only when already installed.
  Audit policy effective-state collection is reported as Unknown where a
  supported native API provider is not available; auditpol.exe is never run.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PWD 'WinAudit-Reports'),
    [switch]$IncludeGpo,
    [switch]$SkipHtml,
    [switch]$SkipJson,
    [switch]$IncludeCsv,
    [string]$BaselinePath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'
$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:Inventory = [ordered]@{}
$script:CollectedAt = Get-Date

function Add-Finding {
    param(
        [string]$Id, [string]$Title, [ValidateSet('Critical','High','Medium','Low','Info','Unknown')][string]$Severity,
        [string]$Category, [string]$Description, [string]$Risk, [string]$Remediation,
        [string]$Status = '', [object]$Evidence = $null
    )
    if([string]::IsNullOrWhiteSpace($Status)) { $Status = if($Severity -eq 'Unknown') { 'Unknown' } else { 'Finding' } }
    $script:Findings.Add([pscustomobject][ordered]@{
        Id=$Id; Title=$Title; Severity=$Severity; Category=$Category
        Status=$Status; Description=$Description; Risk=$Risk
        Remediation=$Remediation; Evidence=$Evidence
    })
}

function Get-RegValue {
    param([string]$Path,[string]$Name)
    try {
        $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $p.$Name
    } catch { return $null }
}

function Add-CheckResult {
    param(
        [string]$Id,[string]$Title,[string]$Category,[bool]$Pass,
        [string]$FailureSeverity,[string]$Description,[string]$Risk,
        [string]$Remediation,[object]$Evidence
    )
    if ($Pass) {
        Add-Finding -Id $Id -Title $Title -Severity Info -Category $Category -Status 'Pass' `
          -Description $Description -Risk 'Geen afwijking vastgesteld door deze controle.' `
          -Remediation 'Geen actie nodig op basis van deze controle.' -Evidence $Evidence
    } else {
        Add-Finding -Id $Id -Title $Title -Severity $FailureSeverity -Category $Category `
          -Description $Description -Risk $Risk -Remediation $Remediation -Evidence $Evidence
    }
}

function Get-CommandSafe {
    param([string]$Name)
    return [bool](Get-Command -Name $Name -ErrorAction SilentlyContinue)
}

# --- System and hardware inventory ---
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $script:Inventory.System = [ordered]@{
        ComputerName=$env:COMPUTERNAME; Manufacturer=$cs.Manufacturer; Model=$cs.Model
        Domain=$cs.Domain; PartOfDomain=$cs.PartOfDomain; OS=$os.Caption
        Version=$os.Version; BuildNumber=$os.BuildNumber; InstallDate=$os.InstallDate
        LastBootUpTime=$os.LastBootUpTime; BIOSVersion=($bios.SMBIOSBIOSVersion -join ', ')
        BIOSReleaseDate=$bios.ReleaseDate; TotalPhysicalMemoryBytes=$cs.TotalPhysicalMemory
    }
} catch {
    Add-Finding -Id 'sys.inventory' -Title 'Systeminventaris niet volledig beschikbaar' -Severity Unknown -Category 'System' `
      -Description 'Windows kon niet alle systeemgegevens leveren.' -Risk 'De audit heeft mogelijk beperkte dekking.' `
      -Remediation 'Controleer CIM/WMI-beschikbaarheid en toegangsrechten.' -Evidence $_.Exception.Message
}

# --- Secure Boot and TPM ---
$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}
if ($null -eq $secureBoot) {
    Add-Finding -Id 'sec.secure-boot' -Title 'Secure Boot-status onbekend' -Severity Unknown -Category 'Boot security' `
      -Description 'Secure Boot kon niet betrouwbaar worden uitgelezen; dit kan onder meer bij legacy BIOS voorkomen.' `
      -Risk 'De status van de bootketenbeveiliging is niet vastgesteld.' `
      -Remediation 'Controleer UEFI-firmware en Secure Boot-status op het apparaat.' -Evidence 'No value returned'
} else {
    Add-CheckResult -Id 'sec.secure-boot' -Title 'Secure Boot' -Category 'Boot security' `
      -Pass ([bool]$secureBoot) -FailureSeverity High `
      -Description 'Controleert of UEFI Secure Boot actief is.' `
      -Risk 'Zonder Secure Boot kunnen ongeautoriseerde bootloaders eerder in de opstartketen worden geladen.' `
      -Remediation 'Controleer UEFI-instellingen, compatibiliteit en organisatiebeleid voordat Secure Boot wordt ingeschakeld.' -Evidence $secureBoot
}

try {
    $tpm = Get-Tpm -ErrorAction Stop
    Add-CheckResult -Id 'sec.tpm' -Title 'TPM beschikbaar en gereed' -Category 'Boot security' `
      -Pass ([bool]($tpm.TpmPresent -and $tpm.TpmReady)) -FailureSeverity High `
      -Description 'Controleert aanwezigheid en gereedheid van de TPM.' `
      -Risk 'TPM-functionaliteit ondersteunt onder meer BitLocker en platformintegriteitscontroles.' `
      -Remediation 'Controleer TPM 2.0-ondersteuning en provisioning via UEFI en organisatiebeleid.' -Evidence $tpm
} catch {
    Add-Finding -Id 'sec.tpm' -Title 'TPM-status onbekend' -Severity Unknown -Category 'Boot security' `
      -Description 'TPM-status kon niet worden uitgelezen.' -Risk 'Platformbeveiliging kon niet volledig worden beoordeeld.' `
      -Remediation 'Controleer TPM-beheer en toegangsrechten.' -Evidence $_.Exception.Message
}

# --- BitLocker ---
try {
    if (Get-CommandSafe 'Get-BitLockerVolume') {
        $vols = @(Get-BitLockerVolume -ErrorAction Stop)
        $script:Inventory.BitLocker = @($vols | Select-Object MountPoint,VolumeType,VolumeStatus,ProtectionStatus,EncryptionMethod,EncryptionPercentage)
        foreach ($v in $vols | Where-Object { $_.VolumeType -eq 'OperatingSystem' }) {
            Add-CheckResult -Id 'sec.bitlocker.os' -Title "BitLocker op OS-volume $($v.MountPoint)" -Category 'Disk protection' `
              -Pass ([string]$v.ProtectionStatus -eq 'On') -FailureSeverity High `
              -Description 'Controleert BitLocker-bescherming van het besturingssysteemvolume.' `
              -Risk 'Bij verlies of diefstal kan data op het apparaat toegankelijk zijn als de schijf niet versleuteld is.' `
              -Remediation 'Schakel BitLocker in volgens organisatiebeleid en borg herstelkeys in de goedgekeurde sleutelopslag.' -Evidence $v
        }
    } else {
        Add-Finding -Id 'sec.bitlocker.os' -Title 'BitLocker-cmdlet niet beschikbaar' -Severity Unknown -Category 'Disk protection' `
          -Description 'Get-BitLockerVolume is niet beschikbaar op deze Windows-installatie.' -Risk 'Schijfversleuteling kon niet worden gecontroleerd.' `
          -Remediation 'Controleer Windows-editie en beschikbare BitLocker-beheerinterfaces.'
    }
} catch {
    Add-Finding -Id 'sec.bitlocker.os' -Title 'BitLocker-status onbekend' -Severity Unknown -Category 'Disk protection' `
      -Description 'BitLocker-status kon niet worden uitgelezen.' -Risk 'Schijfversleuteling kon niet worden beoordeeld.' `
      -Remediation 'Controleer BitLocker-beheer en rechten.' -Evidence $_.Exception.Message
}

# --- Defender ---
try {
    if (Get-CommandSafe 'Get-MpComputerStatus') {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $script:Inventory.Defender = $mp | Select-Object AMServiceEnabled,AntivirusEnabled,AntispywareEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AMProductVersion,AntivirusSignatureLastUpdated
        Add-CheckResult -Id 'sec.defender.realtime' -Title 'Defender realtimebeveiliging' -Category 'Endpoint protection' `
          -Pass ([bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)) -FailureSeverity Critical `
          -Description 'Controleert de gerapporteerde Defender-antivirus- en realtimebeveiligingsstatus.' `
          -Risk 'Malware kan onopgemerkt blijven wanneer realtimebeveiliging uitgeschakeld is.' `
          -Remediation 'Controleer Defender-status, eventuele actieve antivirus van derden en centraal beveiligingsbeleid.' -Evidence $script:Inventory.Defender
        if ($mp.PSObject.Properties.Name -contains 'IsTamperProtected') {
            Add-CheckResult -Id 'sec.defender.tamper' -Title 'Defender Tamper Protection' -Category 'Endpoint protection' `
              -Pass ([bool]$mp.IsTamperProtected) -FailureSeverity High `
              -Description 'Controleert de door Defender gerapporteerde Tamper Protection-status.' `
              -Risk 'Beveiligingsinstellingen kunnen eenvoudiger door malware of ongewenste software worden gewijzigd.' `
              -Remediation 'Schakel Tamper Protection in via de beheerde Defender-configuratie.' -Evidence $mp.IsTamperProtected
        }
    } else {
        Add-Finding -Id 'sec.defender' -Title 'Defender-status niet beschikbaar' -Severity Unknown -Category 'Endpoint protection' `
          -Description 'Defender PowerShell-cmdlets zijn niet beschikbaar.' -Risk 'Endpointbescherming kon niet volledig worden beoordeeld.' `
          -Remediation 'Controleer Defender-installatie en beheerstatus.'
    }
} catch {
    Add-Finding -Id 'sec.defender' -Title 'Defender-status onbekend' -Severity Unknown -Category 'Endpoint protection' `
      -Description 'Defender-status kon niet worden uitgelezen.' -Risk 'Endpointbescherming kon niet worden beoordeeld.' `
      -Remediation 'Controleer Defender-beheer en rechten.' -Evidence $_.Exception.Message
}

# --- Firewall ---
try {
    $fw = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,NotifyOnListen)
    $script:Inventory.FirewallProfiles = $fw
    foreach ($p in $fw) {
        Add-CheckResult -Id ("sec.firewall." + $p.Name.ToLowerInvariant()) -Title "Windows Firewall: $($p.Name)" -Category 'Network security' `
          -Pass ([bool]$p.Enabled) -FailureSeverity Critical `
          -Description "Controleert of het firewallprofiel $($p.Name) actief is." `
          -Risk 'Ongewenst netwerkverkeer kan zonder hostfirewall minder goed worden geblokkeerd.' `
          -Remediation 'Schakel het profiel in via centraal firewallbeleid en controleer uitzonderingsregels.' -Evidence $p
    }
} catch {
    Add-Finding -Id 'sec.firewall' -Title 'Firewallstatus onbekend' -Severity Unknown -Category 'Network security' `
      -Description 'Firewallprofielen konden niet worden uitgelezen.' -Risk 'Hostfirewallstatus is niet vastgesteld.' `
      -Remediation 'Controleer Windows Firewall-service en toegangsrechten.' -Evidence $_.Exception.Message
}

# --- UAC / Guest / AlwaysInstallElevated / WDigest / LSA ---
$uacPath='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$uac=Get-RegValue $uacPath 'EnableLUA'
Add-CheckResult -Id 'sec.uac' -Title 'UAC ingeschakeld' -Category 'Identity and privileges' `
  -Pass ($uac -eq 1) -FailureSeverity High `
  -Description 'Controleert EnableLUA in het lokale beveiligingsbeleid.' `
  -Risk 'UAC uitgeschakeld verzwakt de scheiding tussen standaard- en verhoogde processen.' `
  -Remediation 'Schakel UAC in en valideer applicatiecompatibiliteit en beheerbeleid.' -Evidence @{EnableLUA=$uac;Source='Registry policy indicator; effective enforcement not independently proven'}

$ai1=Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
$ai2=Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
Add-CheckResult -Id 'sec.always-install-elevated' -Title 'AlwaysInstallElevated uitgeschakeld' -Category 'Identity and privileges' `
  -Pass (-not ($ai1 -eq 1 -and $ai2 -eq 1)) -FailureSeverity Critical `
  -Description 'Controleert de machine- en gebruikerspolicy voor AlwaysInstallElevated.' `
  -Risk 'Een gebruiker kan onder bepaalde omstandigheden een MSI-installatie met verhoogde rechten uitvoeren.' `
  -Remediation 'Verwijder AlwaysInstallElevated uit zowel machine- als gebruikersbeleid.' -Evidence @{Machine=$ai1;User=$ai2}

$wd=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
Add-CheckResult -Id 'sec.wdigest' -Title 'WDigest credential caching' -Category 'Credential protection' `
  -Pass ($wd -ne 1) -FailureSeverity High `
  -Description 'Controleert de WDigest UseLogonCredential-configuratiewaarde.' `
  -Risk 'Inschakeling kan het risico vergroten dat aanmeldingsgeheimen in geheugen beschikbaar zijn.' `
  -Remediation 'Stel UseLogonCredential in op 0 of verwijder de onveilige policy volgens Microsoft-richtlijnen.' -Evidence @{UseLogonCredential=$wd;Note='Configuration indicator'}

$lsa=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
Add-CheckResult -Id 'sec.lsa-protection' -Title 'LSA Protection (PPL)' -Category 'Credential protection' `
  -Pass ($lsa -eq 1 -or $lsa -eq 2) -FailureSeverity High `
  -Description 'Controleert de configuratie-indicator voor LSA Protected Process Light.' `
  -Risk 'LSASS is mogelijk minder beschermd tegen toegang door ongewenste processen.' `
  -Remediation 'Activeer LSA Protection volgens Windows-versie en organisatiebeleid; valideer runtime-status afzonderlijk.' -Evidence @{RunAsPPL=$lsa;Note='Registry policy indicator; runtime state may differ'}

# --- NTLM hardening, Credential Guard, VBS/HVCI, LLMNR (registry indicators only) ---
$lmCompat=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
Add-CheckResult -Id 'sec.ntlm.lm-compat' -Title 'LM/NTLM-onderhandelingsniveau versterkt' -Category 'Credential protection' `
  -Pass ($null -ne $lmCompat -and [int]$lmCompat -ge 3) -FailureSeverity Medium `
  -Description 'Controleert LmCompatibilityLevel; een waarde van 3 of hoger verkiest sterkere authenticatieprocedures.' `
  -Risk 'Een lage of ontbrekende waarde kan het gebruik van zwakkere authenticatieprocedures toestaan.' `
  -Remediation 'Stel LmCompatibilityLevel in volgens organisatiebeleid en valideer applicatiecompatibiliteit.' -Evidence @{LmCompatibilityLevel=$lmCompat;Note='Registry configuration indicator'}

$ntlmClient=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'NtlmMinClientSec'
$ntlmServer=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'NtlmMinServerSec'
$ntlmRestrict=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' 'RestrictSendingNTLMTraffic'
Add-CheckResult -Id 'sec.ntlm.outgoing-restricted' -Title 'Uitgaand NTLM-verkeer beperkt' -Category 'Credential protection' `
  -Pass ($null -ne $ntlmRestrict -and [int]$ntlmRestrict -ne 0) -FailureSeverity Medium `
  -Description 'Controleert RestrictSendingNTLMTraffic; een waarde ongelijk aan 0 geeft aan dat uitgaand NTLM-verkeer is beperkt.' `
  -Risk 'Onbeperkt uitgaand NTLM-verkeer kan relay- en credentialthefttechnieken faciliteren.' `
  -Remediation 'Configureer RestrictSendingNTLMTraffic en minimale NTLM-beveiliging via centraal beleid.' -Evidence @{NtlmMinClientSec=$ntlmClient;NtlmMinServerSec=$ntlmServer;RestrictSendingNTLMTraffic=$ntlmRestrict;Note='Registry policy indicators; bitmask-waarden zijn niet gedecodeerd'}

$lsaCfg=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaCfgFlags'
Add-CheckResult -Id 'sec.credential-guard' -Title 'Credential Guard geconfigureerd' -Category 'Credential protection' `
  -Pass ($null -ne $lsaCfg -and [int]$lsaCfg -ge 1) -FailureSeverity Medium `
  -Description 'Controleert LsaCfgFlags als indicator voor Credential Guard-configuratie.' `
  -Risk 'Zonder Credential Guard zijn inloggeheimen mogelijk minder goed afgeschermd.' `
  -Remediation 'Evalueer Credential Guard en Virtualization Based Security volgens Windows-versie en organisatiebeleid.' -Evidence @{LsaCfgFlags=$lsaCfg;Note='Registry configuration indicator; runtime status may differ'}

$vbs=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity'
$hvci=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
Add-CheckResult -Id 'sec.vbs.hvci' -Title 'Hypervisor-protected Code Integrity (geheugenintegriteit)' -Category 'Boot security' `
  -Pass ($null -ne $hvci -and [int]$hvci -eq 1) -FailureSeverity Medium `
  -Description 'Controleert de configuratie-indicator voor HVCI/memory integrity; VBS-indicator is EnableVirtualizationBasedSecurity.' `
  -Risk 'Zonder HVCI zijn bepaalde kernel-exploits minder goed afgeschermd door virtualisatie.' `
  -Remediation 'Schakel memory integrity in na compatibiliteitscontrole van drivers en applicaties.' -Evidence @{EnableVirtualizationBasedSecurity=$vbs;HvciEnabled=$hvci;Note='Registry configuration indicators; effective runtime state may differ'}

$llmnr=Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
if($null -eq $llmnr) {
    Add-Finding -Id 'net.llmnr' -Title 'LLMNR niet via policy uitgeschakeld' -Severity Unknown -Category 'Network security' `
      -Description 'De DNSClient-policywaarde EnableMulticast is niet geconfigureerd; de effectieve LLMNR-status is niet vastgesteld.' `
      -Risk 'LLMNR kan onder bepaalde omstandigheden worden gebruikt voor naamspoofing en relay-aanvallen.' `
      -Remediation 'Configureer LLMNR via beleid en schakel het uit waar het niet nodig is.' -Evidence @{EnableMulticast=$llmnr;Note='Afwezige policywaarde bewijst niet dat LLMNR actief is'}
} else {
    Add-CheckResult -Id 'net.llmnr' -Title 'LLMNR uitgeschakeld via policy' -Category 'Network security' `
      -Pass ([int]$llmnr -eq 0) -FailureSeverity Medium `
      -Description 'Controleert of LLMNR (multicast-naamresolutie) via policy is uitgeschakeld.' `
      -Risk 'LLMNR kan worden misbruikt voor naamspoofing en NTLM-relay-aanvallen.' `
      -Remediation 'Houd LLMNR uitgeschakeld via beheerd beleid.' -Evidence @{EnableMulticast=$llmnr}
}

# --- Password policy: ADSI WinNT provider (no external tools) ---
try {
    $localPolicy = [ADSI]"WinNT://$env:COMPUTERNAME"
    $policyProps = @('MinPasswordLength','MaxPasswordAge','MinPasswordAge','PasswordHistoryLength','LockoutThreshold','LockoutObservationInterval','AutoUnlockInterval')
    $localPw = [ordered]@{}
    foreach($prop in $policyProps) { try { $localPw[$prop] = $localPolicy.Properties[$prop].Value } catch { $localPw[$prop] = $null } }
    $script:Inventory.LocalPasswordPolicy = $localPw
    $minLen = 0
    try { $minLen = [int]$localPw.MinPasswordLength } catch {}
    if($null -eq $localPw.MinPasswordLength) {
        Add-Finding -Id 'identity.password-policy.local' -Title 'Lokaal wachtwoordbeleid onbekend' -Severity Unknown -Category 'Password policy' `
          -Description 'ADSI leverde geen lokale wachtwoordbeleidswaarden.' -Risk 'Minimale wachtwoordlengte, historie en lockoutbeleid zijn niet bevestigd.' `
          -Remediation 'Controleer lokaal beveiligingsbeleid of het toepasselijke domeinbeleid.' -Evidence $localPw
    } else {
        Add-CheckResult -Id 'identity.password-policy.length' -Title 'Minimale wachtwoordlengte (lokaal)' -Category 'Password policy' `
          -Pass ($minLen -ge 14) -FailureSeverity Medium `
          -Description 'Controleert de lokaal gerapporteerde minimale wachtwoordlengte; 14 is hier een auditdrempel, geen universele beleidsnorm.' `
          -Risk 'Een korte minimumlengte kan zwakke wachtwoorden toelaten.' `
          -Remediation 'Stel een passende lengte en phishing-resistente MFA in volgens organisatiebeleid.' -Evidence $localPw
    }
}
catch {
    Add-Finding -Id 'identity.password-policy.local' -Title 'Lokaal wachtwoordbeleid niet uitleesbaar' -Severity Unknown -Category 'Password policy' `
      -Description 'De ADSI WinNT-provider kon het lokale wachtwoordbeleid niet leveren.' -Risk 'Wachtwoordbeleid is niet beoordeeld.' `
      -Remediation 'Controleer beleid via een beheerde Windows-interface.' -Evidence $_.Exception.Message
}

# --- AppLocker effective policy (built-in AppLocker cmdlet only) ---
try {
    if(Get-CommandSafe 'Get-AppLockerPolicy') {
        $ap = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
        [xml]$apXml = $ap
        $ruleCounts = [ordered]@{}
        foreach($collection in @($apXml.AppLockerPolicy.RuleCollection)) {
            if($collection) { $ruleCounts[[string]$collection.Type] = @($collection.ChildNodes | Where-Object { $_.LocalName -like '*Rule' }).Count }
        }
        $script:Inventory.AppLocker = @{RuleCounts=$ruleCounts;PolicyPresent=($ruleCounts.Count -gt 0)}
        if($ruleCounts.Count -eq 0) {
            Add-Finding -Id 'sec.applocker.effective' -Title 'Geen effectieve AppLocker-regels gevonden' -Severity Medium -Category 'Application control' `
              -Description 'De effectieve AppLocker-policy bevatte geen uitleesbare regelcollecties.' -Risk 'Applicatiecontrole via AppLocker is mogelijk niet actief.' `
              -Remediation 'Beoordeel AppLocker of WDAC als applicatiecontrolemaatregel.' -Evidence $script:Inventory.AppLocker
        } else {
            Add-Finding -Id 'sec.applocker.effective' -Title 'Effectieve AppLocker-policy geïnventariseerd' -Severity Info -Category 'Application control' -Status Pass `
              -Description 'Effectieve AppLocker-regelcollecties zijn uitgelezen; aantallen per collectie zijn opgenomen.' -Risk 'Geen afwijking vastgesteld door deze inventarisatie.' `
              -Remediation 'Controleer of regels afdwingen (Enforced) en niet alleen auditmodus gebruiken.' -Evidence $script:Inventory.AppLocker
        }
    } else {
        Add-Finding -Id 'sec.applocker.effective' -Title 'AppLocker-cmdlet niet beschikbaar' -Severity Unknown -Category 'Application control' `
          -Description 'Get-AppLockerPolicy is niet beschikbaar op deze Windows-installatie.' -Risk 'Effectieve AppLocker-policy kon niet worden beoordeeld.' `
          -Remediation 'Controleer AppLocker-ondersteuning en Windows-edities.'
    }
} catch {
    Add-Finding -Id 'sec.applocker.effective' -Title 'AppLocker-status onbekend' -Severity Unknown -Category 'Application control' `
      -Description 'De effectieve AppLocker-policy kon niet worden uitgelezen.' -Risk 'Applicatiecontrole is niet bevestigd.' `
      -Remediation 'Controleer AppLocker-service, rechten en policyprovider.' -Evidence $_.Exception.Message
}

# --- Defender Attack Surface Reduction rules ---
try {
    if(Get-CommandSafe 'Get-MpPreference') {
        $mpp = Get-MpPreference -ErrorAction Stop
        $ids = @($mpp.AttackSurfaceReductionRules_Ids)
        $actions = @($mpp.AttackSurfaceReductionRules_Actions)
        $asr = @()
        for($i=0; $i -lt $ids.Count; $i++) {
            $action = if($i -lt $actions.Count) { [string]$actions[$i] } else { 'Unknown' }
            $actionLabel = switch($action) { '0' {'Disabled'} '1' {'Block'} '2' {'Audit'} '6' {'Warn'} default {'Unknown'} }
            $asr += [pscustomobject]@{RuleId=[string]$ids[$i];Action=$action;ActionLabel=$actionLabel}
        }
        $script:Inventory.DefenderASR = $asr
        $blockCount = @($asr | Where-Object { $_.ActionLabel -eq 'Block' }).Count
        $auditCount = @($asr | Where-Object { $_.ActionLabel -eq 'Audit' }).Count
        $warnCount = @($asr | Where-Object { $_.ActionLabel -eq 'Warn' }).Count
        if($asr.Count -eq 0) {
            Add-Finding -Id 'sec.defender-asr' -Title 'Geen Defender ASR-regels geconfigureerd' -Severity Medium -Category 'Endpoint protection' `
              -Description 'Get-MpPreference rapporteerde geen ASR-regels.' -Risk 'Bescherming tegen veelvoorkomende aanvalstechnieken kan ontbreken.' `
              -Remediation 'Beoordeel en implementeer passende ASR-regels gefaseerd via centraal beleid.' -Evidence @{ConfiguredRules=0}
        } else {
            Add-Finding -Id 'sec.defender-asr' -Title 'Defender ASR-regels geïnventariseerd' -Severity Info -Category 'Endpoint protection' -Status Pass `
              -Description "Er zijn $($asr.Count) ASR-regels geconfigureerd: $blockCount Block, $auditCount Audit en $warnCount Warn." `
              -Risk 'Controleer of de gekozen regels de gewenste aanvalstechnieken afdekken.' `
              -Remediation 'Vergelijk RuleId en Action met de actuele Microsoft ASR-referentie en organisatiebaseline.' -Evidence $asr
        }
    } else {
        Add-Finding -Id 'sec.defender-asr' -Title 'Defender ASR-cmdlet niet beschikbaar' -Severity Unknown -Category 'Endpoint protection' `
          -Description 'Get-MpPreference is niet beschikbaar.' -Risk 'ASR-configuratie kon niet worden gecontroleerd.' -Remediation 'Controleer Defender PowerShell-ondersteuning.'
    }
} catch {
    Add-Finding -Id 'sec.defender-asr' -Title 'ASR-status onbekend' -Severity Unknown -Category 'Endpoint protection' `
      -Description 'ASR-instellingen konden niet worden uitgelezen.' -Risk 'ASR-dekking is niet vastgesteld.' -Remediation 'Controleer Defender-beheer en toegangsrechten.' -Evidence $_.Exception.Message
}

# --- Unattended files and credential-exposure metadata (never export secret values) ---
$unattendRoots = @($env:WINDIR, (Join-Path $env:WINDIR 'Panther'), (Join-Path $env:WINDIR 'System32\Sysprep'), (Join-Path $env:ProgramData 'Microsoft\Windows\UnattendedWinstall')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$unattendCandidates = @()
foreach($root in $unattendRoots) {
    foreach($name in @('unattend.xml','autounattend.xml','sysprep.inf','Panther\unattend.xml','Panther\Unattend\unattend.xml')) {
        $candidate = Join-Path $root $name
        if(Test-Path -LiteralPath $candidate -PathType Leaf) { $unattendCandidates += (Get-Item -LiteralPath $candidate -ErrorAction SilentlyContinue) }
    }
}
$unattendMeta = @()
foreach($file in ($unattendCandidates | Sort-Object FullName -Unique)) {
    $passwordField = $false
    if($file.Extension -ieq '.xml') {
        try {
            [xml]$ux = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            $passwordField = [bool]($ux.SelectNodes('//*[translate(local-name(),"PASSWORD","password")="password" or translate(local-name(),"VALUE","value")="value"]') | Where-Object { $_.LocalName -match 'Password' -or ($_.ParentNode.LocalName -match 'Password' -and $_.LocalName -eq 'Value') } | Select-Object -First 1)
        } catch { $passwordField = $false }
    }
    $unattendMeta += [pscustomobject]@{Path=$file.FullName;Length=$file.Length;LastWriteTime=$file.LastWriteTime;PasswordFieldDetected=$passwordField}
}
$script:Inventory.UnattendedFiles = $unattendMeta
if($unattendMeta.Count -gt 0) {
    Add-Finding -Id 'cred.unattended-files' -Title 'Unattended-bestanden gevonden' -Severity $(if(@($unattendMeta | Where-Object PasswordFieldDetected).Count -gt 0){'High'}else{'Medium'}) -Category 'Credential exposure' `
      -Description 'Bekende unattended/Sysprep-bestanden zijn gevonden. Alleen aanwezigheid en metadata zijn gerapporteerd; eventuele wachtwoordwaarden zijn niet opgenomen.' `
      -Risk 'Installatiebestanden kunnen account- of domeinreferenties bevatten en onnodig toegankelijk zijn.' `
      -Remediation 'Verwijder verouderde installatiebestanden veilig en beperk ACL-toegang; roteer eventuele betrokken geheimen.' -Evidence $unattendMeta
} else {
    Add-Finding -Id 'cred.unattended-files' -Title 'Geen bekende unattended-bestanden gevonden' -Severity Info -Category 'Credential exposure' -Status Pass `
      -Description 'De gecontroleerde bekende locaties bevatten geen unattended-bestanden.' -Risk 'Geen afwijking vastgesteld binnen de gecontroleerde locaties.' -Remediation 'Geen actie nodig; dit is geen volledige schijfbrede zoekactie.'
}

# Secret-bearing file presence checks: names/ACL metadata only; never read key or credential contents.
$secretCandidates = @()
$searchSpecs = @(
    @{Root=(Join-Path $env:ProgramData 'McAfee');Patterns=@('SiteList.xml','*.sitelist')},
    @{Root=(Join-Path $env:USERPROFILE '.ssh');Patterns=@('id_rsa','id_ed25519','id_ecdsa','*.ppk')},
    @{Root=(Join-Path $env:APPDATA 'Microsoft\Credentials');Patterns=@('*')},
    @{Root=(Join-Path $env:LOCALAPPDATA 'Microsoft\Credentials');Patterns=@('*')},
    @{Root=(Join-Path $env:APPDATA 'Microsoft\Protect');Patterns=@('*')},
    @{Root=(Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys');Patterns=@('*')}
)
foreach($spec in $searchSpecs) {
    if($spec.Root -and (Test-Path -LiteralPath $spec.Root)) {
        foreach($pattern in $spec.Patterns) {
            try { $secretCandidates += Get-ChildItem -LiteralPath $spec.Root -Filter $pattern -File -ErrorAction SilentlyContinue | Select-Object -First 200 } catch {}
        }
    }
}
$secretMeta = @()
foreach($f in ($secretCandidates | Sort-Object FullName -Unique)) {
    $aclSummary = 'NotRead'; $owner = 'Unknown'
    try { $acl = Get-Acl -LiteralPath $f.FullName -ErrorAction Stop; $owner = [string]$acl.Owner; $aclSummary = (@($acl.Access | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights):$($_.AccessControlType)" }) -join '; ') } catch {}
    $secretMeta += [pscustomobject]@{Path=$f.FullName;Length=$f.Length;LastWriteTime=$f.LastWriteTime;Owner=$owner;Acl=$aclSummary;ContentRead=$false}
}
$script:Inventory.PotentialSecretFiles = $secretMeta
if($secretMeta.Count -gt 0) {
    Add-Finding -Id 'cred.secret-files' -Title 'Potentieel gevoelige credentialbestanden gevonden' -Severity Medium -Category 'Credential exposure' `
      -Description 'Bestanden in geselecteerde credential- en sleutelopslaglocaties zijn gevonden. Alleen bestandsmetadata en ACL-informatie zijn verzameld; inhoud en geheimen zijn niet gelezen.' `
      -Risk 'Onvoldoende afgeschermde credentialbestanden kunnen lokale of laterale toegang ondersteunen.' `
      -Remediation 'Controleer eigenaar en ACL, beperk toegang tot noodzakelijke principals en roteer geheimen bij vermoedelijke blootstelling.' -Evidence $secretMeta
} else {
    Add-Finding -Id 'cred.secret-files' -Title 'Geen bestanden gevonden in geselecteerde credentiallocaties' -Severity Info -Category 'Credential exposure' -Status Pass `
      -Description 'De beperkte set bekende locaties leverde geen bestanden op; dit is geen volledige secretscan.' -Risk 'Geen afwijking vastgesteld binnen de gecontroleerde locaties.' -Remediation 'Gebruik aanvullend applicatiespecifieke inventarisatie waar nodig.'
}

# --- Saved Wi-Fi profile metadata; inspect XML only for key presence, never keyMaterial value ---
$wifiRoot = Join-Path $env:ProgramData 'Microsoft\Wlansvc\Profiles\Interfaces'
$wifiProfiles = @()
if(Test-Path -LiteralPath $wifiRoot) {
    try {
        foreach($wf in (Get-ChildItem -LiteralPath $wifiRoot -Filter '*.xml' -File -Recurse -ErrorAction SilentlyContinue)) {
            $hasKey = $false; $ssid = $null; $auth = $null; $cipher = $null
            try {
                [xml]$wx = Get-Content -LiteralPath $wf.FullName -Raw -ErrorAction Stop
                $ssidNode = $wx.SelectSingleNode("//*[local-name()='SSID']/*[local-name()='name']")
                if($ssidNode){$ssid=[string]$ssidNode.InnerText}
                $authNode = $wx.SelectSingleNode("//*[local-name()='authEncryption']/*[local-name()='authentication']")
                $cipherNode = $wx.SelectSingleNode("//*[local-name()='authEncryption']/*[local-name()='encryption']")
                if($authNode){$auth=[string]$authNode.InnerText}; if($cipherNode){$cipher=[string]$cipherNode.InnerText}
                $keyNode = $wx.SelectSingleNode("//*[local-name()='keyMaterial']")
                $hasKey = ($null -ne $keyNode)
            } catch {}
            $wifiProfiles += [pscustomobject]@{ProfileFile=$wf.Name;SSID=$ssid;Authentication=$auth;Cipher=$cipher;StoredKeyPresent=$hasKey;KeyValueCollected=$false}
        }
    } catch {}
}
$script:Inventory.SavedWifiProfiles = $wifiProfiles
if($wifiProfiles.Count -gt 0) {
    $withKeys=@($wifiProfiles | Where-Object StoredKeyPresent).Count
    Add-Finding -Id 'net.wifi.saved-profiles' -Title 'Opgeslagen wifi-profielen geïnventariseerd' -Severity $(if($withKeys -gt 0){'Medium'}else{'Info'}) -Category 'Wireless security' `
      -Description "Er zijn $($wifiProfiles.Count) opgeslagen wifi-profielen gevonden; $withKeys bevatten een opgeslagen key-element. SSID en beveiligingsmetadata zijn zichtbaar, de sleutelinhoud is nooit uitgelezen of gerapporteerd." `
      -Risk 'Opgeslagen wifi-profielen kunnen toegang tot draadloze netwerken behouden, ook wanneer een gebruiker het wachtwoord niet meer kent.' `
      -Remediation 'Verwijder ongebruikte profielen via beheerd beleid en beperk lokale toegang tot WLAN-profielopslag.' -Evidence $wifiProfiles
} else {
    Add-Finding -Id 'net.wifi.saved-profiles' -Title 'Geen opgeslagen wifi-profielen gevonden of toegankelijk' -Severity Unknown -Category 'Wireless security' `
      -Description 'De WLAN-profielopslag was leeg, niet aanwezig of niet toegankelijk; er is geen netsh- of ander extern programma gestart.' -Risk 'Opgeslagen wifi-profielen konden niet worden bevestigd.' `
      -Remediation 'Voer de audit met passende leesrechten uit en controleer WLAN-profielopslag via Windows-beheer.'
}

# --- SMBv1 and SMB signing ---
try {
    $smb1=Get-SmbServerConfiguration -ErrorAction Stop
    $smb2=Get-SmbClientConfiguration -ErrorAction Stop
    $script:Inventory.Smb = @{
        Server=$smb1 | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EnableSecuritySignature
        Client=$smb2 | Select-Object EnableSecuritySignature,RequireSecuritySignature
    }
    Add-CheckResult -Id 'net.smb1' -Title 'SMBv1 uitgeschakeld' -Category 'Network security' `
      -Pass (-not [bool]$smb1.EnableSMB1Protocol) -FailureSeverity High `
      -Description 'Controleert of SMBv1 op de SMB-server is uitgeschakeld.' `
      -Risk 'SMBv1 is verouderd en vergroot het aanvalsoppervlak.' `
      -Remediation 'Schakel SMBv1 uit na compatibiliteitscontrole.' -Evidence $script:Inventory.Smb.Server
    Add-CheckResult -Id 'net.smb-signing' -Title 'SMB signing vereist' -Category 'Network security' `
      -Pass ([bool]($smb1.RequireSecuritySignature -and $smb2.RequireSecuritySignature)) -FailureSeverity Medium `
      -Description 'Controleert of SMB signing door client en server wordt vereist.' `
      -Risk 'Zonder verplichte signing neemt het risico op bepaalde relay- en manipulatieaanvallen toe.' `
      -Remediation 'Evalueer compatibiliteit en vereis SMB signing via centraal beleid.' -Evidence $script:Inventory.Smb
} catch {
    Add-Finding -Id 'net.smb' -Title 'SMB-configuratie onbekend' -Severity Unknown -Category 'Network security' `
      -Description 'SMB-configuratie kon niet worden uitgelezen.' -Risk 'SMB-hardening kon niet volledig worden beoordeeld.' `
      -Remediation 'Controleer SMB PowerShell-provider en rechten.' -Evidence $_.Exception.Message
}

# --- RDP / NLA ---
$rdp=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla=Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
if ($rdp -eq 1) {
    Add-Finding -Id 'net.rdp.disabled' -Title 'Remote Desktop uitgeschakeld' -Severity Info -Category 'Remote access' -Status Pass `
      -Description 'De registryconfiguratie geeft aan dat RDP-verbindingen zijn uitgeschakeld.' -Risk 'Geen afwijking vastgesteld.' `
      -Remediation 'Geen actie nodig.' -Evidence @{fDenyTSConnections=$rdp}
} else {
    Add-CheckResult -Id 'net.rdp.nla' -Title 'RDP Network Level Authentication' -Category 'Remote access' `
      -Pass ($nla -eq 1) -FailureSeverity High `
      -Description 'RDP lijkt ingeschakeld; controleert de NLA-configuratie-indicator.' `
      -Risk 'Zonder NLA kunnen externe clients eerder een volledige RDP-sessie opbouwen.' `
      -Remediation 'Vereis NLA en beperk RDP-toegang via firewall en toegangsbeleid.' -Evidence @{RdpDisabled=$rdp;NLA=$nla;Note='Registry configuration indicator'}
}

# --- AutoLogon, guest account, pending reboot (read-only; never read logon secret values) ---
try {
    $wl=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if($null -eq $wl) { throw 'Winlogon registry key not readable' }
    $autoLogon=$wl.AutoAdminLogon
    $wlNames=@($wl.PSObject.Properties.Name)
    $defaultUserConfigured=($wlNames -contains 'DefaultUserName')
    $defaultPasswordPresent=($wlNames -contains 'DefaultPassword')
    Add-CheckResult -Id 'sec.logon.autologon' -Title 'Automatisch aanmelden uitgeschakeld' -Category 'Identity and privileges' `
      -Pass ($autoLogon -ne 1) -FailureSeverity High `
      -Description 'Controleert AutoAdminLogon; geconfigureerde standaardcredentials worden alleen als aanwezigheid gerapporteerd, nooit als waarde.' `
      -Risk 'Automatisch aanmelden kan inloggeheimen onbeschermd in de registry opslaan en ongeautoriseerd lokaal gebruik faciliteren.' `
      -Remediation 'Schakel AutoAdminLogon uit en verwijder opgeslagen standaardcredentials.' -Evidence @{AutoAdminLogon=$autoLogon;DefaultUserNameConfigured=$defaultUserConfigured;DefaultPasswordPresent=$defaultPasswordPresent;SecretValuesCollected=$false}
} catch {}

try {
    if(Get-CommandSafe 'Get-LocalUser') {
        $guest=Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
        if($guest) {
            Add-CheckResult -Id 'identity.guest-account' -Title 'Gastaccount uitgeschakeld' -Category 'Identity and privileges' `
              -Pass (-not [bool]$guest.Enabled) -FailureSeverity Medium `
              -Description 'Controleert of het lokale Gastaccount is uitgeschakeld.' `
              -Risk 'Een actief gastaccount kan ongeautoriseerde toegang vergemakkelijken.' `
              -Remediation 'Schakel het gastaccount uit en beperk netwerktoegang voor gastaccounts via beleid.' -Evidence ($guest | Select-Object Name,Enabled,LastLogon,SID)
        } else {
            Add-Finding -Id 'identity.guest-account' -Title 'Gastaccount niet gevonden' -Severity Info -Category 'Identity and privileges' -Status Pass `
              -Description 'Er is geen lokaal Gastaccount gevonden.' -Risk 'Geen afwijking vastgesteld.' -Remediation 'Geen actie nodig.'
        }
    }
} catch {}

$rebootEvidence=@{}
$rebootEvidence.CBSRebootPending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$rebootEvidence.PendingFileRenameOperations=$null -ne (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations')
$rebootEvidence.WindowsUpdateRebootRequired=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$script:Inventory.PendingRebootIndicators=$rebootEvidence
if($rebootEvidence.CBSRebootPending -or $rebootEvidence.PendingFileRenameOperations -or $rebootEvidence.WindowsUpdateRebootRequired) {
    Add-Finding -Id 'sec.pending-reboot' -Title 'Indicatoren voor een openstaande herstart' -Severity Low -Category 'System' `
      -Description 'Een of meer registry-indicatoren wijzen op een openstaande herstart, mogelijk voor geinstalleerde updates.' `
      -Risk 'Zonder herstart zijn geinstalleerde beveiligingsupdates mogelijk niet volledig actief.' `
      -Remediation 'Installeer updates en herstart het systeem volgens wijzigingsbeleid.' -Evidence $rebootEvidence
} else {
    Add-Finding -Id 'sec.pending-reboot' -Title 'Geen indicators voor een openstaande herstart gevonden' -Severity Info -Category 'System' -Status Pass `
      -Description 'De gecontroleerde registry-indicatoren bevatten geen openstaande herstart.' -Risk 'Dit bewijst niet dat alle updates actief zijn.' -Remediation 'Geen actie nodig op basis van deze beperkte controle.' -Evidence $rebootEvidence
}

# --- Local administrators / services / listening ports inventory ---
try {
    if (Get-CommandSafe 'Get-LocalGroupMember') {
        $admins=@(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource,SID)
        $script:Inventory.LocalAdministrators=$admins
        if ($admins.Count -gt 3) {
            Add-Finding -Id 'identity.local-admins.review' -Title 'Controleer omvang lokale Administrators-groep' -Severity Medium -Category 'Identity and privileges' `
              -Description "De lokale Administrators-groep bevat $($admins.Count) leden." -Risk 'Te veel beheerders vergroot de impact van accountcompromittering.' `
              -Remediation 'Beperk permanente lokale administratorrechten en gebruik beheerde privilegeverhoging.' -Evidence $admins
        }
    }
} catch {}
try {
    $script:Inventory.ListeningPorts=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess)
} catch {}
try {
    $script:Inventory.AutostartRunKeys = @(
        foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
            if(Test-Path $p){ Get-ItemProperty -LiteralPath $p | Select-Object -Property * -ExcludeProperty PS* | ForEach-Object {
                foreach($prop in $_.PSObject.Properties){ [pscustomobject]@{Path=$p;Name=$prop.Name;Command=$prop.Value} }
            }}
        }
    )
} catch {}



# --- WinRM, Print Spooler / Point and Print, startup folders, scheduled tasks (inventory, read-only) ---
try {
    $winrm=Get-CimInstance Win32_Service -Filter "Name='WinRM'" -ErrorAction SilentlyContinue
    $winrmListeners=@()
    $listenerRoot='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
    if(Test-Path $listenerRoot) { $winrmListeners=@(Get-ChildItem -LiteralPath $listenerRoot -ErrorAction SilentlyContinue | Select-Object PSChildName) }
    $script:Inventory.WinRM=@{ServiceState=$(if($winrm){$winrm.State}else{'NotFound'});StartMode=$(if($winrm){$winrm.StartMode}else{$null});ListenerKeys=$winrmListeners}
    if($winrm -and $winrm.State -eq 'Running') {
        Add-Finding -Id 'net.winrm.active' -Title 'WinRM-service actief' -Severity Medium -Category 'Remote access' `
          -Description 'De Windows Remote Management-service draait; configuratiesleutels voor listeners zijn geinventariseerd.' `
          -Risk 'Actieve remotebeheerprotocollen vergroten het beheerde aanvalsoppervlak, vooral zonder hardening van authenticatie en listeners.' `
          -Remediation 'Schakel WinRM uit waar niet nodig en harden listeners en authenticatie volgens organisatiebeleid.' -Evidence $script:Inventory.WinRM
    } else {
        Add-Finding -Id 'net.winrm.active' -Title 'WinRM-service niet actief' -Severity Info -Category 'Remote access' -Status Pass `
          -Description 'De WinRM-service draait niet of is niet gevonden.' -Risk 'Dit bewijst niet dat alle remotebeheerprotocollen zijn uitgeschakeld.' -Remediation 'Geen actie nodig op basis van deze controle.' -Evidence $script:Inventory.WinRM
    }
} catch {}

try {
    $spooler=Get-CimInstance Win32_Service -Filter "Name='Spooler'" -ErrorAction SilentlyContinue
    $pointAndPrintRestrict=Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators'
    $pointAndPrintPrompt=Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings'
    $script:Inventory.PrintSecurity=@{SpoolerState=$(if($spooler){$spooler.State}else{'NotFound'});RestrictDriverInstallationToAdministrators=$pointAndPrintRestrict;UpdatePromptSettings=$pointAndPrintPrompt}
    Add-CheckResult -Id 'sec.print.point-and-print' -Title 'Point and Print-stuurprogramma-installatie beperkt tot beheerders' -Category 'Application control' `
      -Pass ($null -ne $pointAndPrintRestrict -and [int]$pointAndPrintRestrict -eq 1) -FailureSeverity Medium `
      -Description 'Controleert RestrictDriverInstallationToAdministrators; de Print Spooler-status is als aanvullende indicator opgenomen.' `
      -Risk 'Zonder deze beperking kunnen standaardgebruikers printerdrivers installieren, wat privilege-escalatie via kwaadaardige drivers kan faciliteren.' `
      -Remediation 'Configureer Point and Print-beperkingen via beleid en beoordeel de noodzakelijkheid van de Print Spooler-service.' -Evidence $script:Inventory.PrintSecurity
} catch {}

try {
    $startupItems=@()
    $shellFolders=Get-ItemProperty -LiteralPath 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -ErrorAction SilentlyContinue
    if($shellFolders) {
        foreach($keyName in @('Startup','Common Startup')) {
            $folderPath=$shellFolders.$keyName
            if($folderPath -and (Test-Path -LiteralPath $folderPath)) {
                $startupItems += @(Get-ChildItem -LiteralPath $folderPath -File -ErrorAction SilentlyContinue | Select-Object @{n='Folder';e={$keyName}},Name,Length,LastWriteTime)
            }
        }
    }
    $script:Inventory.StartupFolders=$startupItems
    Add-Finding -Id 'sec.persistence.startup-folder' -Title 'Opstartitems in gebruikers- en gedeelde opstartmappen geinventariseerd' -Severity Info -Category 'Persistence' -Status Pass `
      -Description "$($startupItems.Count) bestand(en) gevonden in de gecontroleerde opstartmappen; alleen bestandsmetadata is verzameld." `
      -Risk 'Onbekende items in opstartmappen kunnen worden gebruikt om code automatisch te starten.' `
      -Remediation 'Vergelijk de items met een goedgekeurde baseline en verwijder onbekende items.' -Evidence $startupItems
} catch {}

try {
    if(Get-CommandSafe 'Get-ScheduledTask') {
        $tasks=@(Get-ScheduledTask -ErrorAction Stop)
        $highest=@($tasks | Where-Object { $_.Principal.RunLevel -eq 'Highest' })
        $script:Inventory.ScheduledTasks=@{TotalTasks=$tasks.Count;RunLevelHighest=$highest.Count;Tasks=@($tasks | Select-Object TaskPath,TaskName)}
        Add-Finding -Id 'sec.persistence.scheduled-tasks' -Title 'Takenplanner geinventariseerd' -Severity Info -Category 'Persistence' -Status Pass `
          -Description "$($tasks.Count) geplande taken gevonden; $($highest.Count) daarvan gebruiken RunLevel Highest. Taak-XML en eventuele ingebedde geheimen zijn niet uitgelezen." `
          -Risk 'Onbekende taken met verhoogde rechten kunnen worden gebruikt voor persistentie.' `
          -Remediation 'Valideer taken en hun principals tegen een goedgekeurde baseline.' -Evidence @{TotalTasks=$tasks.Count;RunLevelHighest=$highest.Count}
    }
} catch {}

# --- P1: service inventory, binary signature metadata and PowerShell posture ---
try {
    $serviceRows=@(foreach($svc in (Get-CimInstance Win32_Service -ErrorAction Stop)) {
        $raw=[string]$svc.PathName; $exe=$null
        if($raw -match '^\s*"([^"]+\.exe)"') {$exe=$Matches[1]}
        elseif($raw -match '^\s*(.+?\.exe)(?:\s|$)') {$exe=$Matches[1].Trim('"')}
        $sigStatus='NotChecked'; $signer=$null
        if($exe) { $exe=[Environment]::ExpandEnvironmentVariables($exe) }
        if($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
            try {$sig=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop; $sigStatus=[string]$sig.Status; if($sig.SignerCertificate){$signer=$sig.SignerCertificate.Subject}} catch {$sigStatus='Unavailable'}
        } elseif($exe) {$sigStatus='BinaryNotFound'}
        [pscustomobject]@{Name=$svc.Name;DisplayName=$svc.DisplayName;State=$svc.State;StartMode=$svc.StartMode;StartName=$svc.StartName;ExecutablePath=$exe;SignatureStatus=$sigStatus;Signer=$signer}
    })
    $script:Inventory.Services=$serviceRows
    $badServices=@($serviceRows | Where-Object {$_.StartMode -eq 'Auto' -and $_.State -eq 'Running' -and $_.SignatureStatus -in @('NotSigned','HashMismatch','NotTrusted','BinaryNotFound')})
    if($badServices.Count -gt 0) {
        Add-Finding -Id 'services.autostart.signature' -Title 'Automatisch gestarte services met ontbrekende of ongeldige binary-handtekening' -Severity High -Category 'Services' `
          -Description "$($badServices.Count) draaiende automatische services hebben een binary die niet is ondertekend, niet vertrouwd is, gewijzigd lijkt of niet gevonden kon worden." `
          -Risk 'Onverwachte of gewijzigde servicebinaries kunnen persistentie of privilege-escalatie ondersteunen.' `
          -Remediation 'Valideer service-eigenaar, binarypad, hash en uitgever; verwijder of herstel onbekende services via change control.' -Evidence $badServices
    } else {
        Add-Finding -Id 'services.autostart.signature' -Title 'Geen verdachte service-handtekeningstatus gevonden in gecontroleerde automatische services' -Severity Info -Category 'Services' -Status Pass `
          -Description 'De gecontroleerde draaiende automatische services hadden geen van de geselecteerde problematische handtekeningstatussen.' -Risk 'Een geldige handtekening bewijst niet dat software veilig is.' -Remediation 'Beoordeel onbekende uitgevers en service-ACLs aanvullend.' -Evidence @{ServiceCount=$serviceRows.Count}
    }
} catch {
    Add-Finding -Id 'services.inventory' -Title 'Service-inventaris niet beschikbaar' -Severity Unknown -Category 'Services' `
      -Description 'Services konden niet volledig worden geïnventariseerd.' -Risk 'Serviceconfiguratie en binary-integriteit zijn niet beoordeeld.' -Remediation 'Controleer CIM/WMI-beschikbaarheid en rechten.' -Evidence $_.Exception.Message
}

try {
    $ep=Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy
    $lang=[string]$ExecutionContext.SessionState.LanguageMode
    $sbPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $sb=Get-RegValue $sbPath 'EnableScriptBlockLogging'
    $sbUser=Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $sbWow=Get-RegValue 'HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $invPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    $inv=Get-RegValue $invPath 'EnableModuleLogging'
    $script:Inventory.PowerShellPosture=@{ExecutionPolicy=$ep;LanguageMode=$lang;ScriptBlockLoggingPolicy=$sb;ScriptBlockLoggingUserPolicy=$sbUser;ScriptBlockLoggingWow6432Policy=$sbWow;ModuleLoggingPolicy=$inv}
    if(($sb -ne 1) -and ($sbUser -ne 1) -and ($sbWow -ne 1)) {
        Add-Finding -Id 'sec.powershell.scriptblock-logging' -Title 'PowerShell Script Block Logging niet bevestigd' -Severity Medium -Category 'Logging and monitoring' `
          -Description 'Geen van de gecontroleerde machine-, gebruikers- of 32-bit registry-policy-indicatoren voor Script Block Logging staat op 1. Dit bewijst niet de effectieve loggingstatus.' `
          -Risk 'PowerShell-activiteit kan minder goed forensisch worden onderzocht.' -Remediation 'Configureer Script Block Logging via beheerd beleid en valideer Event ID 4104.' -Evidence $script:Inventory.PowerShellPosture
    }
    if($lang -eq 'FullLanguage') {
        Add-Finding -Id 'sec.powershell.language-mode' -Title 'PowerShell draait in FullLanguage-modus' -Severity Info -Category 'Application control' -Status Pass `
          -Description 'De huidige audit-sessie draait in FullLanguage-modus; dit is op zichzelf geen configuratiefout.' -Risk 'Controleer of WDAC/AppLocker aanvullende uitvoering beperken waar nodig.' -Remediation 'Geen actie nodig op basis van deze sessie-indicator.' -Evidence $script:Inventory.PowerShellPosture
    } else {
        Add-Finding -Id 'sec.powershell.language-mode' -Title 'PowerShell LanguageMode beperkt' -Severity Info -Category 'Application control' -Status Pass `
          -Description "De huidige audit-sessie gebruikt $lang." -Risk 'Een beperkte taalmodus kan scriptmogelijkheden beperken.' -Remediation 'Controleer of dit overeenkomt met de bedoelde WDAC/AppLocker-configuratie.' -Evidence $script:Inventory.PowerShellPosture
    }
} catch {
    Add-Finding -Id 'sec.powershell.posture' -Title 'PowerShell-beveiligingsinstellingen onbekend' -Severity Unknown -Category 'Logging and monitoring' `
      -Description 'PowerShell execution policy of logging-indicatoren konden niet worden uitgelezen.' -Risk 'PowerShell-hardening is niet volledig beoordeeld.' -Remediation 'Controleer PowerShell-beleid en registrytoegang.' -Evidence $_.Exception.Message
}

# --- P1: local account hygiene, Defender exclusions, firewall exposure, SMB ACLs ---
try {
    if(Get-CommandSafe 'Get-LocalUser') {
        $now=Get-Date
        $users=@(Get-LocalUser -ErrorAction Stop | Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordRequired,UserMayChangePassword,SID)
        $script:Inventory.LocalUsers=$users
        $stale=@($users | Where-Object { $_.Enabled -and $_.LastLogon -and $_.LastLogon -lt $now.AddDays(-90) })
        $never=@($users | Where-Object { $_.Enabled -and -not $_.LastLogon })
        if($stale.Count -gt 0) {
            Add-Finding -Id 'identity.local-users.stale' -Title 'Actieve lokale accounts lang niet gebruikt' -Severity Medium -Category 'Identity and privileges' `
              -Description "$($stale.Count) actieve lokale accounts hebben volgens LastLogon meer dan 90 dagen niet aangemeld." `
              -Risk 'Ongebruikte accounts vergroten het aanvalsoppervlak en kunnen ongemerkt bruikbaar blijven.' `
              -Remediation 'Valideer eigenaarschap en gebruik; schakel ongebruikte accounts uit volgens account lifecycle-beleid.' -Evidence $stale
        }
        if($never.Count -gt 0) {
            Add-Finding -Id 'identity.local-users.never-used' -Title 'Actieve lokale accounts zonder geregistreerde aanmelding' -Severity Low -Category 'Identity and privileges' `
              -Description "$($never.Count) actieve lokale accounts hebben geen LastLogon-waarde." `
              -Risk 'Dit kunnen ongebruikte standaard- of provisioningaccounts zijn; LastLogon kan ontbreken door beperkte registratie.' `
              -Remediation 'Controleer of deze accounts nodig zijn en beperk of schakel ongebruikte accounts uit.' -Evidence $never
        }
    } else {
        Add-Finding -Id 'identity.local-users' -Title 'Lokale accountinventaris niet beschikbaar' -Severity Unknown -Category 'Identity and privileges' `
          -Description 'Get-LocalUser is niet beschikbaar.' -Risk 'Lokale account-hygiëne is niet beoordeeld.' -Remediation 'Gebruik een ondersteunde Windows PowerShell-omgeving.'
    }
} catch {
    Add-Finding -Id 'identity.local-users' -Title 'Lokale accountinventaris mislukt' -Severity Unknown -Category 'Identity and privileges' `
      -Description 'Lokale accounts konden niet worden geïnventariseerd.' -Risk 'Account-hygiëne is niet beoordeeld.' -Remediation 'Controleer providerbeschikbaarheid en rechten.' -Evidence $_.Exception.Message
}

try {
    if(Get-CommandSafe 'Get-MpPreference') {
        $pref=Get-MpPreference -ErrorAction Stop
        $exclusions=[ordered]@{
            Paths=@($pref.ExclusionPath);Processes=@($pref.ExclusionProcess)
            Extensions=@($pref.ExclusionExtension);IpAddresses=@($pref.ExclusionIpAddress)
        }
        $script:Inventory.DefenderExclusions=$exclusions
        $exCount=0; foreach($k in $exclusions.Keys){$exCount += @($exclusions[$k]).Count}
        if($exCount -gt 0) {
            Add-Finding -Id 'sec.defender.exclusions' -Title 'Microsoft Defender-exclusions geconfigureerd' -Severity High -Category 'Endpoint protection' `
              -Description "$exCount Defender-exclusion(s) zijn geconfigureerd. De locaties en waarden zijn zichtbaar voor beoordeling." `
              -Risk 'Brede of onnodige exclusions kunnen malware en ongewenste activiteit aan antiviruscontrole onttrekken.' `
              -Remediation 'Valideer iedere exclusion, beperk scope en verwijder uitzonderingen zonder eigenaar of zakelijke noodzaak.' -Evidence $exclusions
        } else {
            Add-Finding -Id 'sec.defender.exclusions' -Title 'Geen Defender-exclusions gerapporteerd' -Severity Info -Category 'Endpoint protection' -Status Pass `
              -Description 'Get-MpPreference rapporteerde geen Defender-exclusions.' -Risk 'Geen afwijking vastgesteld door deze controle.' -Remediation 'Geen actie nodig.' -Evidence $exclusions
        }
    }
} catch {
    Add-Finding -Id 'sec.defender.exclusions' -Title 'Defender-exclusions onbekend' -Severity Unknown -Category 'Endpoint protection' `
      -Description 'Defender-exclusions konden niet worden uitgelezen.' -Risk 'Uitzonderingen op malwarecontrole zijn niet beoordeeld.' -Remediation 'Controleer Defender-beheer en toegangsrechten.' -Evidence $_.Exception.Message
}

try {
    $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop)
    $ruleDetails=@(foreach($r in $rules) {
        $addr=@($r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)
        $ports=@($r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)
        $app=@($r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)
        [pscustomobject]@{Name=$r.Name;DisplayName=$r.DisplayName;Profile=$r.Profile;Program=($app.Program -join ',');LocalAddress=($addr.LocalAddress -join ',');RemoteAddress=($addr.RemoteAddress -join ',');Protocol=($ports.Protocol -join ',');LocalPort=($ports.LocalPort -join ',');RemotePort=($ports.RemotePort -join ',');PolicyStoreSource=$r.PolicyStoreSource}
    })
    $script:Inventory.FirewallInboundAllowRules=$ruleDetails
    $broad=@($ruleDetails | Where-Object { (($_.RemoteAddress -match 'Any|0\.0\.0\.0/0|::/0') -or ($_.LocalPort -match 'Any|\*')) })
    if($broad.Count -gt 0) {
        Add-Finding -Id 'net.firewall.broad-inbound-allow' -Title 'Brede inkomende firewall-toestemmingen' -Severity High -Category 'Network security' `
          -Description "$($broad.Count) ingeschakelde inkomende Allow-regels lijken Any als remote adres of lokale poort toe te staan. Controleer per regel de volledige filtercombinatie." `
          -Risk 'Onnodig brede inbound-regels kunnen netwerkdiensten bereikbaar maken vanaf niet-vertrouwde netwerken.' `
          -Remediation 'Beperk remote adressen, poorten, profielen en programma's tot de minimaal noodzakelijke scope.' -Evidence $broad
    } else {
        Add-Finding -Id 'net.firewall.broad-inbound-allow' -Title 'Geen brede inbound-regels volgens eenvoudige filtercontrole' -Severity Info -Category 'Network security' -Status Pass `
          -Description 'De geselecteerde inbound Allow-regels bevatten geen combinatie die door de eenvoudige brede-regelcontrole is gemarkeerd.' -Risk 'Dit bewijst niet dat alle firewallregels veilig zijn.' -Remediation 'Beoordeel uitzonderingen en effectieve netwerkblootstelling.' -Evidence @{EnabledInboundAllowRuleCount=$ruleDetails.Count}
    }
} catch {
    Add-Finding -Id 'net.firewall.inbound-rules' -Title 'Firewallregels niet uitleesbaar' -Severity Unknown -Category 'Network security' `
      -Description 'Actieve inkomende firewallregels konden niet worden geïnventariseerd.' -Risk 'Netwerktoegang via firewallregels is niet beoordeeld.' -Remediation 'Controleer NetSecurity-cmdlets en rechten.' -Evidence $_.Exception.Message
}

try {
    if(Get-CommandSafe 'Get-SmbShare') {
        $shareRows=@(foreach($sh in (Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special })) {
            $access=@(); try {$access=@(Get-SmbShareAccess -Name $sh.Name -ErrorAction Stop | Select-Object AccountName,AccessControlType,AccessRight)} catch {}
            [pscustomobject]@{Name=$sh.Name;Path=$sh.Path;Description=$sh.Description;EncryptData=$sh.EncryptData;FolderEnumerationMode=$sh.FolderEnumerationMode;Access=$access}
        })
        $script:Inventory.SmbShares=$shareRows
        $wide=@(foreach($sh in $shareRows){ foreach($a in $sh.Access){ if($a.AccessControlType -eq 'Allow' -and $a.AccountName -match 'Everyone|Authenticated Users|BUILTIN\\Users|Domain Users' -and $a.AccessRight -match 'Change|Full') { [pscustomobject]@{Share=$sh.Name;Path=$sh.Path;Account=$a.AccountName;Right=$a.AccessRight} } } })
        if($wide.Count -gt 0) {
            Add-Finding -Id 'net.smb-share-broad-acl' -Title 'SMB-shares met brede wijzigingsrechten' -Severity High -Category 'Network security' `
              -Description 'Een of meer SMB-shares geven brede principals wijzigings- of volledige rechten. NTFS-ACL's kunnen de uiteindelijke toegang verder beperken.' `
              -Risk 'Brede share-rechten kunnen ongeautoriseerde wijziging of verwijdering van gedeelde gegevens mogelijk maken.' `
              -Remediation 'Beperk share- en NTFS-rechten tot expliciete groepen en controleer beide ACL-lagen.' -Evidence $wide
        } else {
            Add-Finding -Id 'net.smb-share-broad-acl' -Title 'Geen brede SMB-share-wijzigingsrechten gevonden' -Severity Info -Category 'Network security' -Status Pass `
              -Description 'Geen matching brede Allow-rechten gevonden in de uitleesbare niet-speciale shares.' -Risk "Share-ACL's zijn niet hetzelfde als effectieve NTFS-toegang." -Remediation 'Beoordeel ook onderliggende NTFS-ACL's.' -Evidence @{ShareCount=$shareRows.Count}
        }
    }
} catch {
    Add-Finding -Id 'net.smb-share-acl' -Title "SMB-share-ACL's onbekend" -Severity Unknown -Category 'Network security' `
      -Description 'SMB-shares of sharetoegangsrechten konden niet worden uitgelezen.' -Risk 'Sharetoegang is niet beoordeeld.' -Remediation 'Controleer SMB-serverprovider en rechten.' -Evidence $_.Exception.Message
}

# --- P1: persistence locations beyond Run keys ---
try {
    $persist=@()
    $persistPaths=@(
      'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
      'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon',
      'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
      'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'
    )
    foreach($rp in $persistPaths) { if(Test-Path -LiteralPath $rp) { $item=Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue; if($item){ foreach($prop in $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $null -ne $_.Value -and [string]$_.Value -ne '' }) { $persist += [pscustomobject]@{Path=$rp;Name=$prop.Name;ValuePresent=$true;ValueLength=([string]$prop.Value).Length;ValueDataCollected=$false} } } } }
    $wmiPersist=@()
    foreach($cls in @(' __EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding')) { $cn=$cls.Trim(); try { $wmiPersist += @(Get-CimInstance -Namespace root/subscription -ClassName $cn -ErrorAction Stop | Select-Object @{n='Class';e={$cn}},Name,ExecutablePath,ScriptingEngine,@{n='CommandConfigured';e={[bool]$_.CommandLineTemplate}},@{n='ScriptConfigured';e={[bool]$_.ScriptText}}) } catch {} }
    $script:Inventory.PersistenceLocations=@{Registry=$persist;WmiSubscriptions=$wmiPersist}
    if($persist.Count -gt 0 -or $wmiPersist.Count -gt 0) {
        Add-Finding -Id 'sec.persistence.locations' -Title 'Aanvullende persistence-locaties bevatten configuratiewaarden' -Severity Medium -Category 'Persistence' `
          -Description 'Waarden uit geselecteerde Winlogon/IFEO/Windows-registrylocaties en WMI event subscriptions zijn geïnventariseerd. Aanwezigheid alleen bewijst geen misbruik.' `
          -Risk 'Onverwachte configuraties kunnen worden gebruikt om code automatisch of bij specifieke events te starten.' `
          -Remediation 'Valideer iedere waarde tegen een goedgekeurde baseline en controleer onbekende binaries/scripts en eigenaren.' -Evidence @{Registry=$persist;WmiSubscriptions=$wmiPersist}
    } else {
        Add-Finding -Id 'sec.persistence.locations' -Title 'Geen waarden gevonden in geselecteerde aanvullende persistence-locaties' -Severity Info -Category 'Persistence' -Status Pass `
          -Description 'De geselecteerde registry- en WMI-locaties leverden geen aanvullende waarden op.' -Risk 'Dit is geen volledige malware- of persistence-scan.' -Remediation 'Geen actie nodig op basis van deze beperkte controle.'
    }
} catch {
    Add-Finding -Id 'sec.persistence.locations' -Title 'Persistence-controle gedeeltelijk mislukt' -Severity Unknown -Category 'Persistence' `
      -Description 'Een of meer aanvullende persistence-locaties konden niet worden uitgelezen.' -Risk 'Persistence-dekking is beperkt.' -Remediation 'Controleer WMI- en registrytoegang.' -Evidence $_.Exception.Message
}

# --- P1: event-log signal counts, metadata only ---
try {
    $since=(Get-Date).AddDays(-7)
    $eventMap=@(
      @{Log='Security';Id=4625;Label='Mislukte aanmeldingen'},
      @{Log='Security';Id=4720;Label='Nieuwe gebruikersaccounts'},
      @{Log='Security';Id=4728;Label='Toevoeging aan globale securitygroep'},
      @{Log='Security';Id=4732;Label='Toevoeging aan lokale securitygroep'},
      @{Log='System';Id=7045;Label='Nieuwe services geïnstalleerd'}
    )
    $eventSignals=@(foreach($spec in $eventMap) { try { $ev=@(Get-WinEvent -FilterHashtable @{LogName=$spec.Log;Id=$spec.Id;StartTime=$since} -MaxEvents 500 -ErrorAction Stop); [pscustomobject]@{Log=$spec.Log;EventId=$spec.Id;Label=$spec.Label;Count=$ev.Count;CountIsCapped=($ev.Count -ge 500);Latest=if($ev.Count){($ev | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated}else{$null}} } catch { [pscustomobject]@{Log=$spec.Log;EventId=$spec.Id;Label=$spec.Label;Count=$null;Latest=$null;ReadStatus='Unavailable'} } })
    $script:Inventory.EventLogSignals7Days=$eventSignals
    $known=@($eventSignals | Where-Object { $null -ne $_.Count })
    if($known.Count -gt 0) {
        Add-Finding -Id 'monitoring.event-signals' -Title 'Security- en System-eventsignalen (laatste 7 dagen)' -Severity Info -Category 'Logging and monitoring' -Status Pass `
          -Description 'Alleen aantallen (maximaal 500 per event-ID) en meest recente tijdstippen van geselecteerde event-ID’s zijn verzameld; eventinhoud en accountdetails zijn niet geëxporteerd.' `
          -Risk 'Hoge aantallen of onverwachte wijzigingen verdienen nader onderzoek; aantallen zijn op zichzelf geen bewijs van incidenten.' `
          -Remediation 'Correlateer opvallende aantallen met SIEM, change records en endpointcontext.' -Evidence $eventSignals
    } else {
        Add-Finding -Id 'monitoring.event-signals' -Title 'Event-logsignalen niet beschikbaar' -Severity Unknown -Category 'Logging and monitoring' `
          -Description 'De geselecteerde eventlogs konden niet worden uitgelezen.' -Risk 'Beperkte zichtbaarheid in geselecteerde securitygebeurtenissen.' -Remediation 'Controleer eventlogservice, bewaartermijn en leesrechten.' -Evidence $eventSignals
    }
} catch {
    Add-Finding -Id 'monitoring.event-signals' -Title 'Event-logcontrole mislukt' -Severity Unknown -Category 'Logging and monitoring' `
      -Description 'Eventlogsignalen konden niet worden verzameld.' -Risk 'Logging-signalen zijn niet beoordeeld.' -Remediation 'Controleer eventlogtoegang.' -Evidence $_.Exception.Message
}

# --- P2: richer AppLocker enforcement metadata ---
try {
    if($script:Inventory.AppLocker) {
        $effectiveXml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
        [xml]$effectiveDoc=$effectiveXml
        $enforcement=@(foreach($rc in @($effectiveDoc.AppLockerPolicy.RuleCollection)) { if($rc){[pscustomobject]@{Type=[string]$rc.Type;EnforcementMode=[string]$rc.EnforcementMode;RuleCount=@($rc.ChildNodes | Where-Object {$_.LocalName -like '*Rule'}).Count}} })
        $script:Inventory.AppLocker.Enforcement=$enforcement
        $auditOnly=@($enforcement | Where-Object {$_.EnforcementMode -eq 'AuditOnly'}).Count
        if($auditOnly -gt 0) {
            Add-Finding -Id 'sec.applocker.audit-only' -Title 'AppLocker bevat AuditOnly-regelcollecties' -Severity Medium -Category 'Application control' `
              -Description "$auditOnly AppLocker-collectie(s) staan in AuditOnly-modus." -Risk 'AuditOnly registreert potentieel geblokkeerde uitvoering maar dwingt deze niet af.' `
              -Remediation 'Beoordeel auditresultaten en schakel gefaseerd over naar EnforceRules waar passend.' -Evidence $enforcement
        }
    }
} catch {}

# --- Audit policy: no auditpol.exe. Report registry-backed policy signals only. ---
$auditRoot='HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\Audit'
$auditValues=@()
try {
    if(Test-Path $auditRoot) {
        $auditValues=Get-ItemProperty -LiteralPath $auditRoot | Select-Object -Property * -ExcludeProperty PS*
    }
} catch {}
$script:Inventory.AuditPolicyPolicyValues=$auditValues
Add-Finding -Id 'sec.audit-policy.effective' -Title 'Advanced Audit Policy effectieve status niet via auditpol opgehaald' -Severity Unknown -Category 'Logging and monitoring' -Status 'Unknown' `
  -Description 'Deze standalone editie voert auditpol.exe niet uit. Registry-policywaarden zijn geen sluitend bewijs van de effectieve auditconfiguratie.' `
  -Risk 'Auditdekking kan niet betrouwbaar worden bevestigd met alleen policy-registrywaarden.' `
  -Remediation 'Controleer de effectieve auditpolicy via een door de organisatie goedgekeurde Windows-beheerinterface of breid deze implementatie uit met een native Windows API-provider.' `
  -Evidence @{PolicyRegistryValues=$auditValues;ExternalExecutablesInvoked=$false}

# --- Optional GPO collection through installed GroupPolicy module ---
if($IncludeGpo) {
    $gpoInfo=[ordered]@{Attempted=$true;ModuleAvailable=$false;ComputerResult=$null;UserResult=$null;DomainGpos=@();Notes=@()}
    try {
        if(Get-Module -ListAvailable -Name GroupPolicy) {
            Import-Module GroupPolicy -ErrorAction Stop
            $gpoInfo.ModuleAvailable=$true
            try {
                if(Get-Command Get-GPResultantSetOfPolicy -ErrorAction SilentlyContinue) {
                    $rsopPath=Join-Path ([IO.Path]::GetTempPath()) ("WinAudit-RSoP-$([guid]::NewGuid().ToString('N')).xml")
                    try {
                        Get-GPResultantSetOfPolicy -ReportType Xml -Path $rsopPath -ErrorAction Stop | Out-Null
                        if(Test-Path -LiteralPath $rsopPath) {
                            [xml]$rsopXml=Get-Content -LiteralPath $rsopPath -Raw -ErrorAction Stop
                            $gpoInfo.RSoPReportCollected=$true
                            $gpoInfo.RSoPTopLevelElements=@($rsopXml.DocumentElement.ChildNodes | ForEach-Object LocalName)
                            $gpoInfo.Notes += 'RSoP XML is generated in the temporary directory; this is a resultant policy report, not a complete per-setting LSDOU precedence proof.'
                        }
                    } catch { $gpoInfo.Notes += "RSoP report failed: $($_.Exception.Message)" }
                    Remove-Item -LiteralPath $rsopPath -Force -ErrorAction SilentlyContinue
                    $gpoInfo.Notes += 'No GPO settings are changed.'
                }
            } catch { $gpoInfo.Notes += $_.Exception.Message }
            try {
                if($env:USERDNSDOMAIN -and (Get-Command Get-GPO -ErrorAction SilentlyContinue)) {
                    $gpoInfo.DomainGpos=@(Get-GPO -All -Domain $env:USERDNSDOMAIN -ErrorAction Stop | Select-Object DisplayName,Id,GpoStatus,CreationTime,ModificationTime)
                }
            } catch { $gpoInfo.Notes += "Domain GPO enumeration failed: $($_.Exception.Message)" }
        } else {
            $gpoInfo.Notes += 'GroupPolicy module is not installed; no module installation was attempted.'
        }
    } catch { $gpoInfo.Notes += $_.Exception.Message }
    $script:Inventory.Gpo=$gpoInfo
    if(-not $gpoInfo.ModuleAvailable) {
        Add-Finding -Id 'gpo.collection' -Title 'GPO-module niet beschikbaar' -Severity Unknown -Category 'Group Policy' `
          -Description 'De optionele GroupPolicy-module is niet aanwezig.' -Risk 'Domein-GPO-inventarisatie is niet uitgevoerd.' `
          -Remediation 'Voer de audit uit op een beheersysteem waarop RSAT Group Policy al beschikbaar is, of gebruik Windows-native RSoP-beheer.' -Evidence $gpoInfo
    }
}


# --- P2: compare with a previous WinAudit JSON report (read-only) ---
$baselineComparison=$null
if($BaselinePath) {
    try {
        $base=Get-Content -LiteralPath $BaselinePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $baseMap=@{}
        foreach($bf in @($base.Findings)) { if($bf.Id){$baseMap[[string]$bf.Id]=$bf} }
        $currentMap=@{}
        foreach($cf in $script:Findings) { $currentMap[[string]$cf.Id]=$cf }
        $new=@(); $changed=@(); $resolved=@()
        foreach($id in $currentMap.Keys) {
            if(-not $baseMap.ContainsKey($id)) { $new += $currentMap[$id] }
            elseif(([string]$baseMap[$id].Severity -ne [string]$currentMap[$id].Severity) -or ([string]$baseMap[$id].Status -ne [string]$currentMap[$id].Status)) {
                $changed += [pscustomobject]@{Id=$id;PreviousSeverity=$baseMap[$id].Severity;CurrentSeverity=$currentMap[$id].Severity;PreviousStatus=$baseMap[$id].Status;CurrentStatus=$currentMap[$id].Status}
            }
        }
        foreach($id in $baseMap.Keys) { if(-not $currentMap.ContainsKey($id)){$resolved += $baseMap[$id]} }
        $baselineComparison=[pscustomobject]@{BaselinePath=$BaselinePath;NewFindings=$new;ChangedFindings=$changed;NotPresentInCurrentScan=$resolved;NewCount=$new.Count;ChangedCount=$changed.Count;NotPresentCount=$resolved.Count}
        $script:Inventory.BaselineComparison=$baselineComparison
        Add-Finding -Id 'report.baseline-delta' -Title 'Vergelijking met vorige audit' -Severity Info -Category 'Reporting' -Status Pass `
          -Description "$($new.Count) nieuwe, $($changed.Count) gewijzigde en $($resolved.Count) niet meer aanwezige bevindingen ten opzichte van de baseline." `
          -Risk 'Een verdwenen bevinding is niet automatisch opgelost; de controle kan ook niet meer beschikbaar zijn.' `
          -Remediation 'Valideer wijzigingen en maak na goedkeuring een nieuwe baseline.' -Evidence $baselineComparison
    } catch {
        Add-Finding -Id 'report.baseline-delta' -Title 'Baselinevergelijking mislukt' -Severity Unknown -Category 'Reporting' `
          -Description 'Het opgegeven baselinebestand kon niet worden verwerkt.' -Risk 'Delta-analyse is niet beschikbaar.' -Remediation 'Gebruik een eerder WinAudit JSON-rapport.' -Evidence $_.Exception.Message
    }
}

# --- Summary and output ---
$counts=[ordered]@{}
foreach($s in @('Critical','High','Medium','Low','Info','Unknown')) {
    $counts[$s]=@($script:Findings | Where-Object Severity -eq $s).Count
}
$report=[pscustomobject][ordered]@{
    Product='WinAudit Pure PowerShell'
    Version='1.3.0'
    GeneratedAt=$script:CollectedAt.ToString('o')
    ComputerName=$env:COMPUTERNAME
    IsElevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    ReadOnly=$true
    ExternalExecutablesInvoked=$false
    BaselineComparison=$baselineComparison
    Summary=$counts
    Findings=@($script:Findings)
    Inventory=$script:Inventory
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$jsonPath=Join-Path $OutputDirectory "WinAudit-$stamp.json"
$htmlPath=Join-Path $OutputDirectory "WinAudit-$stamp.html"
$csvPath=Join-Path $OutputDirectory "WinAudit-$stamp-findings.csv"
if(-not $SkipJson) {
    $report | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
}

if($IncludeCsv) {
    $script:Findings | Select-Object Id,Severity,Category,Status,Title,Description,Risk,Remediation | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
}

if(-not $SkipHtml) {
    $rows=foreach($f in $script:Findings) {
        $sev=[System.Net.WebUtility]::HtmlEncode([string]$f.Severity)
        $title=[System.Net.WebUtility]::HtmlEncode([string]$f.Title)
        $desc=[System.Net.WebUtility]::HtmlEncode([string]$f.Description)
        $risk=[System.Net.WebUtility]::HtmlEncode([string]$f.Risk)
        $fix=[System.Net.WebUtility]::HtmlEncode([string]$f.Remediation)
        $evidence=[System.Net.WebUtility]::HtmlEncode(($f.Evidence | ConvertTo-Json -Depth 5 -Compress))
        "<article class='finding' data-severity='$sev'><div class='top'><span class='pill $sev'>$sev</span><span class='id'>$([System.Net.WebUtility]::HtmlEncode([string]$f.Id))</span></div><h3>$title</h3><p>$desc</p><h4>Waarom is dit een risico?</h4><p>$risk</p><h4>Hoe dit op te lossen</h4><p>$fix</p><details><summary>Technisch bewijs</summary><pre>$evidence</pre></details></article>"
    }
    $summaryCards=foreach($k in $counts.Keys){"<div class='metric'><b>$($counts[$k])</b><span>$k</span></div>"}
    $html=@"
<!doctype html>
<html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WinAudit – $([System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME))</title>
<style>
:root{color-scheme:light dark;--bg:#f4f6fa;--panel:#fff;--fg:#172033;--muted:#64748b;--line:#dce2ea;--accent:#2563eb}
:root.dark{--bg:#0b1220;--panel:#121c2d;--fg:#e5edf8;--muted:#9aabc2;--line:#29364a;--accent:#7aa7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 Segoe UI,Arial,sans-serif}
header{padding:28px max(22px,calc((100% - 1120px)/2));background:var(--panel);border-bottom:1px solid var(--line)}
main{max-width:1120px;margin:24px auto;padding:0 20px}.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
button,select,input{background:var(--panel);color:var(--fg);border:1px solid var(--line);border-radius:9px;padding:9px 12px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:18px 0}
.metric,.finding,.section{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:16px}
.metric b{display:block;font-size:27px}.metric span,.muted{color:var(--muted)}
.finding{margin:12px 0}.top{display:flex;justify-content:space-between;gap:12px;align-items:center}.pill{border-radius:20px;padding:3px 9px;font-size:12px;font-weight:700;background:#64748b22}
.Critical{color:#dc2626}.High{color:#ea580c}.Medium{color:#ca8a04}.Low{color:#2563eb}.Info{color:#16a34a}.Unknown{color:#64748b}
h1{margin:0 0 5px}h2{margin-top:28px}h3{margin:8px 0}h4{margin:12px 0 2px}.id,small{color:var(--muted);font-size:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--muted)}details{margin-top:10px}summary{cursor:pointer;color:var(--accent)}
@media print{.toolbar{display:none}body{background:white;color:black}.finding,.metric{break-inside:avoid;border:1px solid #bbb}}
</style></head><body>
<header><h1>WinAudit – Security Audit</h1><div class="muted">$([System.Net.WebUtility]::HtmlEncode($env:COMPUTERNAME)) · $($script:CollectedAt.ToString('yyyy-MM-dd HH:mm:ss')) · Read-only</div></header>
<main><div class="toolbar"><input id="q" placeholder="Zoek bevindingen…"><select id="severity"><option value="">Alle risiconiveaus</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option><option>Unknown</option></select><button id="theme">Dark / light</button><button onclick="window.print()">Afdrukken / PDF</button></div>
<h2>Beveiliging in één oogopslag</h2><div class="metrics">$($summaryCards -join "`n")</div>
<h2>Prioritaire hardening-aanbevelingen</h2><section class="section"><ol>$((@($script:Findings | Where-Object { $_.Severity -in @('Critical','High','Medium') } | Sort-Object @{Expression={switch($_.Severity){'Critical'{0};'High'{1};'Medium'{2};default{3}}}} | Select-Object -First 8 | ForEach-Object { "<li><b>$([System.Net.WebUtility]::HtmlEncode($_.Title))</b> — $([System.Net.WebUtility]::HtmlEncode($_.Remediation))</li>" }) -join "`n"))</ol></section>
<h2>Bevindingen en aanbevelingen</h2>$($rows -join "`n")
<h2>Inventaris</h2><section class="section"><pre>$([System.Net.WebUtility]::HtmlEncode(($script:Inventory | ConvertTo-Json -Depth 7)))</pre></section>
<p class="muted">WinAudit Pure PowerShell $($report.Version). Een Pass betekent alleen dat de betreffende controle geen afwijking vond. Unknown is geen Pass.</p></main>
<script>
const q=document.getElementById('q'),s=document.getElementById('severity');
function filter(){document.querySelectorAll('.finding').forEach(x=>{let ok=(!s.value||x.dataset.severity===s.value)&&x.innerText.toLowerCase().includes(q.value.toLowerCase());x.hidden=!ok})}
q.addEventListener('input',filter);s.addEventListener('change',filter);
document.getElementById('theme').addEventListener('click',()=>document.documentElement.classList.toggle('dark'));
if(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches)document.documentElement.classList.add('dark');
</script></body></html>
"@
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8
}

Write-Host "WinAudit Pure PowerShell audit completed." -ForegroundColor Green
Write-Host "Findings: Critical=$($counts.Critical), High=$($counts.High), Medium=$($counts.Medium), Unknown=$($counts.Unknown)"
if(-not $SkipHtml){Write-Host "HTML: $htmlPath"}
if(-not $SkipJson){Write-Host "JSON: $jsonPath"}
if($IncludeCsv){Write-Host "CSV: $csvPath"}
