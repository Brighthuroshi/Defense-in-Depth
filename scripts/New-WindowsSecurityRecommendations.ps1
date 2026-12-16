[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputReportPath,
    [Parameter(Mandatory)]
    [string]$OutputPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $InputReportPath -PathType Leaf)) {
    throw ("Input report was not found: {0}" -f $InputReportPath)
}

$inputFullPath = (Resolve-Path -LiteralPath $InputReportPath).Path
$outputFullPath = [System.IO.Path]::GetFullPath($OutputPath)
if ([string]::Equals($inputFullPath, $outputFullPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputPath must not overwrite the baseline input report.'
}

$report = Get-Content -LiteralPath $InputReportPath -Raw | ConvertFrom-Json
if ($null -eq $report.Checks) {
    throw 'The input file is not a Windows baseline report: Checks is missing.'
}

function ConvertTo-SafeMarkdown {
    param([AllowNull()][object]$Value)

    $text = [string]$Value
    $text = $text -replace '[\r\n]+', ' '
    $text = $text -replace '&', '&amp;'
    $text = $text -replace '`', '\`'
    $text = $text -replace '<', '&lt;'
    $text = $text -replace '>', '&gt;'
    $text = $text -replace '\|', '&#124;'
    return $text.Trim()
}

function Add-Recommendation {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Priority,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Evidence,
        [Parameter(Mandatory)][string]$SuggestedAction
    )

    $recommendations.Add([pscustomobject]@{
        Category        = $Category
        Priority        = $Priority
        Title           = $Title
        Evidence        = $Evidence
        SuggestedAction = $SuggestedAction
    })
}

$recommendations = [System.Collections.Generic.List[object]]::new()
$checks = @($report.Checks)
foreach ($check in $checks) {
    if ($check.Status -eq 'Fail') {
        Add-Recommendation -Category 'Suggested fix' -Priority ([string]$check.Severity) `
            -Title ([string]$check.Name) -Evidence ([string]$check.Details) `
            -SuggestedAction ([string]$check.Remediation)
    }
    elseif ($check.Status -eq 'Not Assessed') {
        Add-Recommendation -Category 'Validation needed' -Priority 'Info' `
            -Title ([string]$check.Name) -Evidence ([string]$check.Details) `
            -SuggestedAction ([string]$check.Remediation)
    }
}

$securityEvents = @()
$securityEventsProperty = $report.PSObject.Properties['SecurityEventSummary']
if ($null -ne $securityEventsProperty -and $null -ne $securityEventsProperty.Value) {
    $securityEvents = @($securityEventsProperty.Value)
}

$notableEventGuidance = @{
    1102 = @{
        Priority = 'High'
        Action   = 'Verify the clearing action and actor against approved maintenance. If unexplained, preserve available logs from other sources and follow incident-response procedures.'
    }
    4719 = @{
        Priority = 'Medium'
        Action   = 'Verify the audit-policy change, actor, and timing against an approved change. Restore required audit coverage through managed policy if the change was unauthorized.'
    }
    4720 = @{
        Priority = 'Medium'
        Action   = 'Confirm the account creation and initiating actor were approved; disable or remove an unauthorized account through your normal response process.'
    }
    4722 = @{
        Priority = 'Medium'
        Action   = 'Confirm the account enablement was approved and required; disable an unauthorized account through your normal response process.'
    }
    4725 = @{
        Priority = 'Low'
        Action   = 'Confirm the account disablement matches an approved access change.'
    }
    4726 = @{
        Priority = 'Medium'
        Action   = 'Confirm the account deletion and initiating actor were approved; preserve related records if the change is unexpected.'
    }
    4728 = @{
        Priority = 'High'
        Action   = 'Verify the global security-group membership addition and actor against approved access requests; remove unauthorized membership through managed administration.'
    }
    4729 = @{
        Priority = 'Low'
        Action   = 'Confirm the global security-group membership removal matches an approved access change.'
    }
    4732 = @{
        Priority = 'High'
        Action   = 'Verify the local security-group membership addition and actor against approved access requests; remove unauthorized membership through managed administration.'
    }
    4733 = @{
        Priority = 'Low'
        Action   = 'Confirm the local security-group membership removal matches an approved access change.'
    }
    4738 = @{
        Priority = 'Medium'
        Action   = 'Confirm the account change and initiating actor were approved, especially if privileged properties changed.'
    }
    4740 = @{
        Priority = 'Medium'
        Action   = 'Review the account and caller computer with the account owner; distinguish expected lockouts from repeated or coordinated attempts.'
    }
    4648 = @{
        Priority = 'Low'
        Action   = 'Confirm the explicit-credential use and process context are expected for the account and target server.'
    }
    4672 = @{
        Priority = 'Low'
        Action   = 'Confirm the privileged logon belongs to an authorized administrator and expected administrative activity; this event is common on managed systems.'
    }
}

$notableIds = @($notableEventGuidance.Keys | ForEach-Object { [int]$_ })
foreach ($eventId in $notableIds) {
    $eventGroups = @($securityEvents | Where-Object { [int]$_.EventId -eq $eventId })
    if ($eventGroups.Count -eq 0) {
        continue
    }

    $eventName = [string]$eventGroups[0].EventName
    $eventCount = 0
    foreach ($eventGroup in $eventGroups) {
        $eventCount += [int]$eventGroup.EventCount
    }

    $actors = @($eventGroups | ForEach-Object { [string]$_.Actor } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique | Select-Object -First 10)
    $targets = @($eventGroups | ForEach-Object { [string]$_.Target } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique | Select-Object -First 10)
    $evidenceParts = @("Observed {0} event(s)." -f $eventCount)
    if ($actors.Count -gt 0) { $evidenceParts += ("Actor(s): {0}." -f ($actors -join ', ')) }
    if ($targets.Count -gt 0) { $evidenceParts += ("Target(s): {0}." -f ($targets -join ', ')) }
    if ($eventGroups.Count -gt 10) { $evidenceParts += ("Showing at most 10 distinct groups/accounts from {0} groups." -f $eventGroups.Count) }

    Add-Recommendation -Category 'Event review' -Priority $notableEventGuidance[$eventId].Priority `
        -Title ("Review {0} events" -f $eventName) -Evidence ($evidenceParts -join ' ') `
        -SuggestedAction $notableEventGuidance[$eventId].Action
}

$optimizationItems = [System.Collections.Generic.List[string]]::new()
$trustedRangesProperty = $report.PSObject.Properties['TrustedIpRanges']
$trustedRanges = @()
if ($null -ne $trustedRangesProperty -and $null -ne $trustedRangesProperty.Value) {
    $trustedRanges = @($trustedRangesProperty.Value)
}
if ($trustedRanges.Count -eq 0) {
    $optimizationItems.Add('Maintain an approved IPv4/IPv6 address and CIDR list for the endpoint, including expected VPN or managed egress ranges, then rerun the source-IP comparison.')
}
$optimizationItems.Add('Retain or centrally collect Windows Security events according to organizational policy; this local report is limited to retained events and at most 10,000 matching events per run.')
$optimizationItems.Add('Restrict access to generated reports because they can contain account names, IP addresses, and security-event context.')

$eventTypeSummary = @(
    $securityEvents |
        Group-Object -Property EventId, EventName |
        ForEach-Object {
            $total = 0
            foreach ($eventGroup in $_.Group) {
                $total += [int]$eventGroup.EventCount
            }
            [pscustomobject]@{
                EventId    = $_.Group[0].EventId
                EventName  = $_.Group[0].EventName
                GroupCount = $_.Count
                EventCount = $total
            }
        } |
        Sort-Object -Property EventId
)

$failedCount = @($checks | Where-Object { $_.Status -eq 'Fail' }).Count
$notAssessedCount = @($checks | Where-Object { $_.Status -eq 'Not Assessed' }).Count
$passedCount = @($checks | Where-Object { $_.Status -eq 'Pass' }).Count
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('# Windows Security Review and Recommendations')
$lines.Add('')
$lines.Add('Generated from the local baseline JSON by transparent rules. This is not an LLM-generated assessment, a verified incident determination, or authorization to change system settings.')
$lines.Add('')
$lines.Add(('- Baseline generated: {0}' -f (ConvertTo-SafeMarkdown $report.GeneratedAt)))
$lines.Add(('- Log lookback: {0} day(s)' -f (ConvertTo-SafeMarkdown $report.LookbackDays)))
$lines.Add(('- Checks: {0} passed, {1} failed, {2} not assessed' -f $passedCount, $failedCount, $notAssessedCount))
$lines.Add('')
$lines.Add('## Suggested fixes and validation')
$lines.Add('')
if ($recommendations.Count -eq 0) {
    $lines.Add('No failed or unassessed baseline checks were reported.')
}
else {
    foreach ($recommendation in $recommendations) {
        $lines.Add(('- **[{0} / {1}] {2}**' -f (ConvertTo-SafeMarkdown $recommendation.Category), (ConvertTo-SafeMarkdown $recommendation.Priority), (ConvertTo-SafeMarkdown $recommendation.Title)))
        $lines.Add(('  - Evidence: {0}' -f (ConvertTo-SafeMarkdown $recommendation.Evidence)))
        $lines.Add(('  - Suggested action: {0}' -f (ConvertTo-SafeMarkdown $recommendation.SuggestedAction)))
    }
}
$lines.Add('')
$lines.Add('## Security event summary')
$lines.Add('')
if ($eventTypeSummary.Count -eq 0) {
    $lines.Add('No high-signal event groups were included in the baseline report.')
}
else {
    $lines.Add('| Event ID | Event | Groups | Events |')
    $lines.Add('| ---: | --- | ---: | ---: |')
    foreach ($eventType in $eventTypeSummary) {
        $lines.Add(('| {0} | {1} | {2} | {3} |' -f $eventType.EventId, (ConvertTo-SafeMarkdown $eventType.EventName), $eventType.GroupCount, $eventType.EventCount))
    }
}
$lines.Add('')
$lines.Add('## Optimization opportunities')
$lines.Add('')
foreach ($optimization in $optimizationItems) {
    $lines.Add(('- {0}' -f (ConvertTo-SafeMarkdown $optimization)))
}
$lines.Add('')
$lines.Add('## Model integration boundary')
$lines.Add('')
$lines.Add('This version uses local rules and makes no network requests. A future model adapter can consume the baseline JSON and return recommendation records with `Category`, `Priority`, `Title`, `Evidence`, and `SuggestedAction`; the Markdown renderer can remain unchanged. No account names, IP addresses, or event data are sent to a model by this script.')
$lines.Add('')
$lines.Add('Suggested actions are guidance for an authorized administrator to review. This tool does not apply fixes.')

$lines | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output ("Recommendations report saved to: {0}" -f $OutputPath)
