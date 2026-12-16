[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputPath,
    [Parameter()]
    [ValidateRange(1, 365)]
    [int]$LookbackDays = 7,
    [Parameter()]
    [string[]]$TrustedIpRanges = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$checks = [System.Collections.Generic.List[object]]::new()
$securityEventNames = @{
    4616 = 'System time changed'
    4624 = 'Successful logon'
    4625 = 'Failed logon'
    4634 = 'Logoff'
    4647 = 'User-initiated logoff'
    4648 = 'Explicit credentials used'
    4672 = 'Special privileges assigned'
    4719 = 'Audit policy changed'
    4720 = 'User account created'
    4722 = 'User account enabled'
    4725 = 'User account disabled'
    4726 = 'User account deleted'
    4728 = 'Member added to global security group'
    4729 = 'Member removed from global security group'
    4732 = 'Member added to local security group'
    4733 = 'Member removed from local security group'
    4738 = 'User account changed'
    4740 = 'Account locked out'
    1102 = 'Security audit log cleared'
}
$requiredAuditSubcategories = @(
    [pscustomobject]@{ Name = 'Logon'; Guid = '0CCE9215'; Success = $true; Failure = $true }
    [pscustomobject]@{ Name = 'Account Lockout'; Guid = '0CCE9217'; Success = $false; Failure = $true }
    [pscustomobject]@{ Name = 'Special Logon'; Guid = '0CCE921B'; Success = $true; Failure = $false }
    [pscustomobject]@{ Name = 'Other System Events'; Guid = '0CCE9214'; Success = $true; Failure = $false }
    [pscustomobject]@{ Name = 'Audit Policy Change'; Guid = '0CCE922F'; Success = $true; Failure = $false }
    [pscustomobject]@{ Name = 'User Account Management'; Guid = '0CCE9235'; Success = $true; Failure = $true }
    [pscustomobject]@{ Name = 'Security Group Management'; Guid = '0CCE9237'; Success = $true; Failure = $true }
)

function Add-BaselineCheck {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [ValidateSet('Pass', 'Fail', 'Not Assessed')]
        [string]$Status,
        [Parameter(Mandatory)]
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$Severity,
        [Parameter(Mandatory)]
        [string]$Details,
        [Parameter(Mandatory)]
        [string]$Remediation
    )

    $checks.Add([pscustomobject]@{
        Name        = $Name
        Status      = $Status
        Severity    = $Severity
        Details     = $Details
        Remediation = $Remediation
    })
}

function ConvertTo-IpNetwork {
    param([Parameter(Mandatory)][string]$Range)

    $parts = $Range.Trim().Split('/')
    if ($parts.Count -gt 2 -or $parts[0].Contains('%')) {
        throw ("Invalid trusted IP range: {0}" -f $Range)
    }

    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$address)) {
        throw ("Invalid trusted IP address: {0}" -f $Range)
    }

    $maxPrefix = $address.GetAddressBytes().Length * 8
    $prefixLength = $maxPrefix
    if ($parts.Count -eq 2 -and (-not [int]::TryParse($parts[1], [ref]$prefixLength) -or $prefixLength -lt 0 -or $prefixLength -gt $maxPrefix)) {
        throw ("Invalid CIDR prefix length: {0}" -f $Range)
    }

    [pscustomobject]@{
        Address      = $address
        PrefixLength = $prefixLength
        Range        = $Range.Trim()
    }
}

function Test-IpInNetwork {
    param(
        [Parameter(Mandatory)][System.Net.IPAddress]$Address,
        [Parameter(Mandatory)][psobject]$Network
    )

    if ($Address.AddressFamily -ne $Network.Address.AddressFamily) {
        return $false
    }

    $addressBytes = $Address.GetAddressBytes()
    $networkBytes = $Network.Address.GetAddressBytes()
    [int]$wholeBytes = [math]::Floor($Network.PrefixLength / 8)
    for ($index = 0; $index -lt $wholeBytes; $index++) {
        if ($addressBytes[$index] -ne $networkBytes[$index]) {
            return $false
        }
    }

    $remainingBits = $Network.PrefixLength % 8
    if ($remainingBits -gt 0) {
        $mask = 255 -shl (8 - $remainingBits)
        if (($addressBytes[$wholeBytes] -band $mask) -ne ($networkBytes[$wholeBytes] -band $mask)) {
            return $false
        }
    }

    return $true
}

function Get-EventDataMap {
    param([Parameter(Mandatory)][System.Diagnostics.Eventing.Reader.EventRecord]$Event)

    $map = @{}
    $eventXml = [xml]$Event.ToXml()
    foreach ($data in $eventXml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
        $map[$data.GetAttribute('Name')] = $data.InnerText
    }
    return $map
}

function Get-EventAccount {
    param(
        [Parameter(Mandatory)][hashtable]$Data,
        [Parameter(Mandatory)][string]$UserField,
        [Parameter(Mandatory)][string]$DomainField
    )

    $user = [string]$Data[$UserField]
    if ([string]::IsNullOrWhiteSpace($user)) {
        return ''
    }

    $domain = [string]$Data[$DomainField]
    if ([string]::IsNullOrWhiteSpace($domain)) {
        return $user
    }
    return '{0}\{1}' -f $domain, $user
}

if ($env:OS -ne 'Windows_NT') {
    throw 'This checker supports Windows only.'
}

$trustedRangeText = @(
    foreach ($rangeText in $TrustedIpRanges) {
        $rangeText -split '[,;\r\n]' | ForEach-Object { $_.Trim() }
    }
) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$trustedNetworks = @($trustedRangeText | ForEach-Object { ConvertTo-IpNetwork -Range $_ })

try {
    $command = Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        Add-BaselineCheck -Name 'Microsoft Defender Antivirus' -Status 'Not Assessed' -Severity 'Info' `
            -Details 'Get-MpComputerStatus is unavailable.' `
            -Remediation 'Confirm antivirus protection with the endpoint security product approved for this device.'
    }
    else {
        $status = Get-MpComputerStatus
        $antivirusProperty = $status.PSObject.Properties['AntivirusEnabled']
        $realtimeProperty = $status.PSObject.Properties['RealTimeProtectionEnabled']
        if ($null -eq $antivirusProperty -or $null -eq $realtimeProperty) {
            throw 'The Defender status command did not return the expected properties.'
        }

        if ($antivirusProperty.Value -and $realtimeProperty.Value) {
            Add-BaselineCheck -Name 'Microsoft Defender Antivirus' -Status 'Pass' -Severity 'Info' `
                -Details 'Antivirus and real-time protection are enabled.' `
                -Remediation 'No action indicated by this check.'
        }
        else {
            Add-BaselineCheck -Name 'Microsoft Defender Antivirus' -Status 'Fail' -Severity 'High' `
                -Details ("Antivirus enabled: {0}; real-time protection enabled: {1}. This check does not determine whether another antivirus product is active." -f $antivirusProperty.Value, $realtimeProperty.Value) `
                -Remediation 'Confirm an approved antivirus product is active. If Microsoft Defender is intended, review its policy and restore antivirus and real-time protection through your approved management tools.'
        }
    }
}
catch {
    Add-BaselineCheck -Name 'Microsoft Defender Antivirus' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read Defender status: {0}" -f $_.Exception.Message) `
        -Remediation 'Confirm antivirus protection with the endpoint security product approved for this device.'
}

try {
    $command = Get-Command -Name Get-NetFirewallProfile -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        Add-BaselineCheck -Name 'Windows Firewall' -Status 'Not Assessed' -Severity 'Info' `
            -Details 'Get-NetFirewallProfile is unavailable.' `
            -Remediation 'Verify that the approved host firewall is enabled for all applicable network profiles.'
    }
    else {
        $profiles = @(Get-NetFirewallProfile)
        if ($profiles.Count -eq 0) {
            Add-BaselineCheck -Name 'Windows Firewall' -Status 'Not Assessed' -Severity 'Info' `
                -Details 'No firewall profiles were returned.' `
                -Remediation 'Verify firewall status using your approved Windows administration tools.'
        }
        else {
            $disabledProfiles = @($profiles | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
            if ($disabledProfiles.Count -eq 0) {
                Add-BaselineCheck -Name 'Windows Firewall' -Status 'Pass' -Severity 'Info' `
                    -Details 'All returned firewall profiles are enabled.' `
                    -Remediation 'No action indicated by this check.'
            }
            else {
                Add-BaselineCheck -Name 'Windows Firewall' -Status 'Fail' -Severity 'High' `
                    -Details ("Firewall is disabled for profile(s): {0}." -f ($disabledProfiles -join ', ')) `
                    -Remediation 'Enable the applicable Windows Firewall profiles through your approved management tools and verify required application rules.'
            }
        }
    }
}
catch {
    Add-BaselineCheck -Name 'Windows Firewall' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read firewall profiles: {0}" -f $_.Exception.Message) `
        -Remediation 'Verify firewall status using your approved Windows administration tools.'
}

try {
    $command = Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        Add-BaselineCheck -Name 'BitLocker system-drive protection' -Status 'Not Assessed' -Severity 'Info' `
            -Details 'Get-BitLockerVolume is unavailable.' `
            -Remediation 'Verify system-drive encryption with your approved disk-encryption management tools.'
    }
    else {
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive
        if ($null -eq $volume) {
            Add-BaselineCheck -Name 'BitLocker system-drive protection' -Status 'Not Assessed' -Severity 'Info' `
                -Details 'No BitLocker volume information was returned for the system drive.' `
                -Remediation 'Verify system-drive encryption with your approved disk-encryption management tools.'
        }
        elseif ($volume.VolumeStatus -eq 'FullyEncrypted' -and $volume.ProtectionStatus -eq 'On') {
            Add-BaselineCheck -Name 'BitLocker system-drive protection' -Status 'Pass' -Severity 'Info' `
                -Details 'The system drive is fully encrypted and protection is on.' `
                -Remediation 'No action indicated by this check.'
        }
        else {
            Add-BaselineCheck -Name 'BitLocker system-drive protection' -Status 'Fail' -Severity 'Medium' `
                -Details ("Volume status: {0}; protection status: {1}." -f $volume.VolumeStatus, $volume.ProtectionStatus) `
                -Remediation "Review your organization's encryption requirements and enable or complete BitLocker protection through approved device-management procedures."
        }
    }
}
catch {
    Add-BaselineCheck -Name 'BitLocker system-drive protection' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read BitLocker status: {0}" -f $_.Exception.Message) `
        -Remediation 'Verify system-drive encryption with your approved disk-encryption management tools.'
}

try {
    $uac = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA
    if ($uac -eq 1) {
        Add-BaselineCheck -Name 'User Account Control' -Status 'Pass' -Severity 'Info' `
            -Details 'UAC EnableLUA is enabled.' `
            -Remediation 'No action indicated by this check.'
    }
    else {
        Add-BaselineCheck -Name 'User Account Control' -Status 'Fail' -Severity 'High' `
            -Details ("UAC EnableLUA is {0}." -f $uac) `
            -Remediation 'Review application compatibility and enable UAC through approved policy or device-management tools.'
    }
}
catch {
    Add-BaselineCheck -Name 'User Account Control' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read the UAC policy value: {0}" -f $_.Exception.Message) `
        -Remediation 'Verify UAC configuration using your approved Windows administration tools.'
}

try {
    $rdp = Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
    if ($rdp -eq 1) {
        Add-BaselineCheck -Name 'Remote Desktop' -Status 'Pass' -Severity 'Info' `
            -Details 'Incoming Remote Desktop connections are disabled by the local setting.' `
            -Remediation 'No action indicated by this check.'
    }
    elseif ($rdp -eq 0) {
        Add-BaselineCheck -Name 'Remote Desktop' -Status 'Fail' -Severity 'Medium' `
            -Details 'Incoming Remote Desktop connections are enabled by the local setting.' `
            -Remediation 'Disable Remote Desktop if it is not required. If required, restrict access through approved network controls and strong authentication.'
    }
    else {
        Add-BaselineCheck -Name 'Remote Desktop' -Status 'Not Assessed' -Severity 'Info' `
            -Details ("Unexpected fDenyTSConnections value: {0}." -f $rdp) `
            -Remediation 'Verify Remote Desktop configuration using your approved Windows administration tools.'
    }
}
catch {
    Add-BaselineCheck -Name 'Remote Desktop' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read the Remote Desktop setting: {0}" -f $_.Exception.Message) `
        -Remediation 'Verify Remote Desktop configuration using your approved Windows administration tools.'
}

try {
    $command = Get-Command -Name Confirm-SecureBootUEFI -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        Add-BaselineCheck -Name 'Secure Boot' -Status 'Not Assessed' -Severity 'Info' `
            -Details 'Confirm-SecureBootUEFI is unavailable.' `
            -Remediation 'Verify Secure Boot support and state in the device firmware or through approved management tools.'
    }
    elseif (Confirm-SecureBootUEFI) {
        Add-BaselineCheck -Name 'Secure Boot' -Status 'Pass' -Severity 'Info' `
            -Details 'Secure Boot is enabled.' `
            -Remediation 'No action indicated by this check.'
    }
    else {
        Add-BaselineCheck -Name 'Secure Boot' -Status 'Fail' -Severity 'Medium' `
            -Details 'Secure Boot is disabled.' `
            -Remediation 'Confirm firmware and operating-system compatibility, then enable Secure Boot through your approved change process if supported.'
    }
}
catch {
    Add-BaselineCheck -Name 'Secure Boot' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not confirm Secure Boot state: {0}" -f $_.Exception.Message) `
        -Remediation 'Verify Secure Boot support and state in the device firmware or through approved management tools.'
}

$auditPol = Get-Command -Name auditpol.exe -ErrorAction SilentlyContinue
if ($null -eq $auditPol) {
    Add-BaselineCheck -Name 'Windows security audit policy' -Status 'Not Assessed' -Severity 'Info' `
        -Details 'auditpol.exe is unavailable.' `
        -Remediation 'Verify that successful and failed logon auditing is enabled through approved policy.'
}
else {
    try {
        $auditOutput = @(& $auditPol.Source /get /category:* /r 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw (($auditOutput | ForEach-Object { [string]$_ }) -join ' ')
        }

        $auditRows = @(($auditOutput -join [Environment]::NewLine) | ConvertFrom-Csv)
        $missingAuditSettings = [System.Collections.Generic.List[string]]::new()
        foreach ($requiredPolicy in $requiredAuditSubcategories) {
            $policy = $auditRows |
                Where-Object { $_.'Subcategory GUID' -match $requiredPolicy.Guid } |
                Select-Object -First 1
            if ($null -eq $policy) {
                throw ("The {0} audit subcategory was not present in auditpol output." -f $requiredPolicy.Name)
            }

            $auditSetting = [string]$policy.'Inclusion Setting'
            if ($auditSetting -notmatch '(?i)^(No Auditing|Success|Failure|Success and Failure)$') {
                throw ("The {0} audit setting could not be interpreted on this Windows language: {1}" -f $requiredPolicy.Name, $auditSetting)
            }

            $successAuditing = $auditSetting -match '(?i)\bSuccess\b'
            $failureAuditing = $auditSetting -match '(?i)\bFailure\b'
            if (($requiredPolicy.Success -and -not $successAuditing) -or
                ($requiredPolicy.Failure -and -not $failureAuditing)) {
                $expected = @()
                if ($requiredPolicy.Success) { $expected += 'success' }
                if ($requiredPolicy.Failure) { $expected += 'failure' }
                $missingAuditSettings.Add(("{0}: {1} (requires {2})" -f $requiredPolicy.Name, $auditSetting, ($expected -join ' and ')))
            }
        }

        if ($missingAuditSettings.Count -eq 0) {
            Add-BaselineCheck -Name 'Windows security audit policy' -Status 'Pass' -Severity 'Info' `
                -Details 'The required logon, account, privilege, audit-policy, and system-event audit subcategories are enabled.' `
                -Remediation 'No action indicated by this check.'
        }
        else {
            Add-BaselineCheck -Name 'Windows security audit policy' -Status 'Fail' -Severity 'Medium' `
                -Details ("Required audit coverage is missing or incomplete: {0}." -f ($missingAuditSettings -join '; ')) `
                -Remediation 'Enable the required success/failure audit subcategories through approved Group Policy or device-management policy.'
        }
    }
    catch {
        Add-BaselineCheck -Name 'Windows security audit policy' -Status 'Not Assessed' -Severity 'Info' `
            -Details ("Could not read or interpret required audit policies: {0}" -f $_.Exception.Message) `
            -Remediation 'Run with an account permitted to read audit policy, then verify the required logon, account, privilege, audit-policy, and system-event coverage.'
    }
}

$loginWindowStart = (Get-Date).AddDays(-$LookbackDays)
$securityEventIds = @($securityEventNames.Keys | ForEach-Object { [int]$_ })
$securityEventRows = @()
$securityEventSummary = @()
$loginEventSummary = @()
$securityEventParseErrors = 0
try {
    $eventQuery = @{
        LogName   = 'Security'
        Id        = $securityEventIds
        StartTime = $loginWindowStart
    }
    try {
        $securityEventRows = @(Get-WinEvent -FilterHashtable $eventQuery -MaxEvents 10000 -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            throw
        }
    }

    $securityEventRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($event in $securityEventRows) {
        try {
            $eventData = Get-EventDataMap -Event $event
            $sourceText = [string]$eventData['IpAddress']
            $sourceAddress = $null
            $sourceIp = ''
            if (-not [string]::IsNullOrWhiteSpace($sourceText) -and
                [System.Net.IPAddress]::TryParse($sourceText, [ref]$sourceAddress)) {
                if ($sourceAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and $sourceAddress.IsIPv4MappedToIPv6) {
                    $sourceAddress = $sourceAddress.MapToIPv4()
                }

                if (-not [System.Net.IPAddress]::IsLoopback($sourceAddress) -and
                    -not $sourceAddress.Equals([System.Net.IPAddress]::Any) -and
                    -not $sourceAddress.Equals([System.Net.IPAddress]::IPv6Any)) {
                    $sourceIp = $sourceAddress.ToString()
                }
            }

            $actor = Get-EventAccount -Data $eventData -UserField 'SubjectUserName' -DomainField 'SubjectDomainName'
            $target = Get-EventAccount -Data $eventData -UserField 'TargetUserName' -DomainField 'TargetDomainName'
            if ([string]::IsNullOrWhiteSpace($target)) {
                $target = [string]$eventData['MemberName']
            }
            if ([string]::IsNullOrWhiteSpace($target)) {
                $target = [string]$eventData['GroupName']
            }
            $contextFields = @(
                'TargetServerName', 'ProcessName', 'PrivilegeList', 'SubcategoryName',
                'AuditPolicyChanges', 'GroupName', 'MemberName', 'CallerComputerName',
                'NewUacValue', 'OldUacValue', 'ServiceName'
            )
            $context = @(
                foreach ($field in $contextFields) {
                    $value = [string]$eventData[$field]
                    if (-not [string]::IsNullOrWhiteSpace($value)) {
                        '{0}={1}' -f $field, $value
                    }
                }
            ) -join '; '

            $securityEventRecords.Add([pscustomobject]@{
                EventId        = [int]$event.Id
                EventName      = $securityEventNames[[int]$event.Id]
                EventTime      = $event.TimeCreated.ToString('o')
                SourceIp       = $sourceIp
                Actor          = $actor
                Target         = $target
                LogonType      = [string]$eventData['LogonType']
                Context        = $context
            })
        }
        catch {
            $securityEventParseErrors++
        }
    }

    $securityEventSummary = @(
        $securityEventRecords |
            Group-Object -Property EventId, EventName, SourceIp, Actor, Target, LogonType, Context |
            ForEach-Object {
                $first = $_.Group[0]
                $latestEvent = $_.Group | Sort-Object -Property EventTime -Descending | Select-Object -First 1
                [pscustomobject]@{
                    EventId        = $first.EventId
                    EventName      = $first.EventName
                    EventCount     = $_.Count
                    SourceIp       = $first.SourceIp
                    Actor          = $first.Actor
                    Target         = $first.Target
                    LogonType      = $first.LogonType
                    Context        = $first.Context
                    LatestEventTime = $latestEvent.EventTime
                }
            }
    )

    $loginEventSummary = @(
        foreach ($eventGroup in $securityEventSummary | Where-Object {
            $_.EventId -in @(4624, 4625) -and -not [string]::IsNullOrWhiteSpace($_.SourceIp)
        }) {
            $address = [System.Net.IPAddress]::Parse($eventGroup.SourceIp)
                $trusted = $null
                if ($trustedNetworks.Count -gt 0) {
                    $trusted = $false
                    foreach ($network in $trustedNetworks) {
                        if (Test-IpInNetwork -Address $address -Network $network) {
                            $trusted = $true
                            break
                        }
                    }
                }
                [pscustomobject]@{
                    EventId        = $eventGroup.EventId
                    EventName      = $eventGroup.EventName
                    EventCount     = $eventGroup.EventCount
                    SourceIp       = $eventGroup.SourceIp
                    Actor          = $eventGroup.Actor
                    Target         = $eventGroup.Target
                    LogonType      = $eventGroup.LogonType
                    Context        = $eventGroup.Context
                    LatestEventTime = $eventGroup.LatestEventTime
                    TrustedSource  = $trusted
                }
        }
    )

    if ($securityEventRows.Count -eq 0) {
        Add-BaselineCheck -Name 'Windows Security event review' -Status 'Not Assessed' -Severity 'Info' `
            -Details ("No selected high-signal Security events were found in the last {0} day(s) of retained log data." -f $LookbackDays) `
            -Remediation 'Confirm relevant audit policies are enabled and review a period with retained Security events.'
    }
    elseif ($securityEventRows.Count -ge 10000 -or $securityEventParseErrors -gt 0) {
        Add-BaselineCheck -Name 'Windows Security event review' -Status 'Not Assessed' -Severity 'Info' `
            -Details ("Read {0} event(s); results may be incomplete because the query limit was reached or {1} event(s) could not be parsed." -f $securityEventRows.Count, $securityEventParseErrors) `
            -Remediation 'Review the retained Security log in smaller time windows to confirm complete coverage.'
    }
    else {
        Add-BaselineCheck -Name 'Windows Security event review' -Status 'Pass' -Severity 'Info' `
            -Details ("Read {0} high-signal event(s) across {1} event group(s)." -f $securityEventRows.Count, $securityEventSummary.Count) `
            -Remediation 'Review flagged security events against approved account and change-management activity.'
    }

    if ($loginEventSummary.Count -eq 0) {
        Add-BaselineCheck -Name 'Login source IP review' -Status 'Not Assessed' -Severity 'Info' `
            -Details 'No non-loopback source IP addresses were available from retained 4624/4625 logon events.' `
            -Remediation 'Review the Security log and confirm the selected logon events contain source IP information.'
    }
    elseif ($trustedNetworks.Count -eq 0) {
        Add-BaselineCheck -Name 'Login source IP review' -Status 'Not Assessed' -Severity 'Info' `
            -Details ("Summarized {0} logon event group(s) from {1} source IP(s), but no trusted IP/CIDR ranges were supplied for comparison." -f $loginEventSummary.Count, (@($loginEventSummary.SourceIp | Select-Object -Unique).Count)) `
            -Remediation 'Supply trusted addresses or CIDR ranges with -TrustedIpRanges to identify source IPs outside the expected set.'
    }
    else {
        $untrustedSources = @($loginEventSummary | Where-Object { -not $_.TrustedSource })
        $unexpectedIps = @($untrustedSources.SourceIp | Select-Object -Unique)
        $successfulUnexpected = @($untrustedSources | Where-Object { $_.EventId -eq 4624 })
        $partialResults = @()
        if ($securityEventRows.Count -ge 10000) { $partialResults += 'the 10,000-event query limit was reached' }
        if ($securityEventParseErrors -gt 0) { $partialResults += ("{0} event(s) could not be parsed" -f $securityEventParseErrors) }
        $partialNote = if ($partialResults.Count -gt 0) { ' Results may be incomplete because ' + ($partialResults -join ' and ') + '.' } else { '' }

        if ($unexpectedIps.Count -gt 0) {
            $severity = if ($successfulUnexpected.Count -gt 0) { 'High' } else { 'Medium' }
            Add-BaselineCheck -Name 'Login source IP review' -Status 'Fail' -Severity $severity `
                -Details ("Found source IP(s) outside the supplied trusted ranges: {0}.{1}" -f ($unexpectedIps -join ', '), $partialNote) `
                -Remediation 'Verify each source IP and account with the device owner. If a successful logon is unauthorized, follow your incident-response process to contain the device, revoke sessions, and protect affected credentials.'
        }
        elseif ($partialResults.Count -gt 0) {
            Add-BaselineCheck -Name 'Login source IP review' -Status 'Not Assessed' -Severity 'Info' `
                -Details ("No out-of-range IP was observed in the processed events, but {0}." -f ($partialResults -join ' and ')) `
                -Remediation 'Review the retained Security log in smaller time windows or with sufficient event-log access to confirm complete coverage.'
        }
        else {
            Add-BaselineCheck -Name 'Login source IP review' -Status 'Pass' -Severity 'Info' `
                -Details ("All {0} observed source IP(s) matched the supplied trusted ranges." -f (@($loginEventSummary.SourceIp | Select-Object -Unique).Count)) `
                -Remediation 'No action indicated by this check.'
        }
    }
}
catch {
    Add-BaselineCheck -Name 'Windows Security event review' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read or analyze Security events: {0}" -f $_.Exception.Message) `
        -Remediation 'Run with an account permitted to read the Security log and verify that the requested lookback is available.'
    Add-BaselineCheck -Name 'Login source IP review' -Status 'Not Assessed' -Severity 'Info' `
        -Details ("Could not read or analyze Security logon events: {0}" -f $_.Exception.Message) `
        -Remediation 'Run with an account permitted to read the Security log and verify that the requested lookback is available.'
}

$report = [pscustomobject]@{
    GeneratedAt          = [DateTimeOffset]::Now.ToString('o')
    LookbackDays         = $LookbackDays
    LookbackStart        = $loginWindowStart.ToString('o')
    TrustedIpRanges      = @($trustedNetworks | ForEach-Object { $_.Range })
    EventIds             = $securityEventIds
    Checks               = @($checks)
    SecurityEventSummary = @($securityEventSummary)
    LoginEventSummary    = @($loginEventSummary)
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

$checks | Format-Table -Property Name, Status, Severity, Details, Remediation -Wrap -AutoSize | Out-Host
$failed = @($checks | Where-Object { $_.Status -eq 'Fail' }).Count
$notAssessed = @($checks | Where-Object { $_.Status -eq 'Not Assessed' }).Count
Write-Output ("Summary: {0} passed, {1} failed, {2} not assessed." -f (@($checks | Where-Object Status -eq 'Pass').Count), $failed, $notAssessed)
if ($securityEventSummary.Count -gt 0) {
    $displayEvents = @($securityEventSummary | Sort-Object -Property LatestEventTime -Descending | Select-Object -First 100)
    Write-Output ("High-signal Security event summary; displaying {0} of {1} groups (full data is in JSON)." -f $displayEvents.Count, $securityEventSummary.Count)
    $displayEvents |
        Format-Table -Property EventId, EventName, EventCount, SourceIp, Actor, Target, LogonType, Context, LatestEventTime -Wrap -AutoSize |
        Out-Host
}
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Write-Output ("JSON report saved to: {0}" -f $OutputPath)
}
