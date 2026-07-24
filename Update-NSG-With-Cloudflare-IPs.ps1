<#
.SYNOPSIS
    Compares Cloudflare's published IP ranges to an Azure NSG rule and updates the rule if they differ.

.DESCRIPTION
    Downloads the current Cloudflare IPv4 ranges from:
        https://www.cloudflare.com/ips-v4
    (The endpoint returns a plain-text list of CIDR ranges, one per line.)

    IPv6 ranges are intentionally excluded. Azure NSG security rules cannot mix IPv4 and
    IPv6 prefixes in the same rule (ResourceCannotContainAddressPrefixesFromDifferentAddressFamilies),
    so this script only manages the IPv4 rule.

    The combined list is compared against the SourceAddressPrefixes currently configured
    on a specified Azure Network Security Group (NSG) rule. If the lists match, no changes
    are made. If they differ, the NSG rule is updated to match the current Cloudflare ranges.

    This script only WRITES to the NSG when a difference is found, and the update step is
    wrapped in ShouldProcess, so it can be safely dry-run with -WhatIf.

.PARAMETER SubscriptionId
    Azure subscription ID that contains the target NSG. If omitted, the current Az context's
    subscription is used.

.PARAMETER ResourceGroupName
    Resource group containing the target Network Security Group.

.PARAMETER NsgName
    Name of the Network Security Group containing the rule to check/update.

.PARAMETER RuleName
    Name of the NSG security rule whose SourceAddressPrefixes should match Cloudflare's ranges.

.PARAMETER UseManagedIdentity
    Use the system-assigned/user-assigned managed identity of the host running this script
    (e.g. an Azure Automation Runbook or Azure VM) instead of interactive login.

.PARAMETER LogPath
    Folder where a timestamped log file will be written. Defaults to this script's folder.

.EXAMPLE
    .\Update-CloudflareIPsInAzureNSG.ps1 -ResourceGroupName "RG-Network" -NsgName "NSG-Perimeter" -RuleName "Allow-Cloudflare"

    Compares Cloudflare's ranges to the "Allow-Cloudflare" rule and updates it only if needed.

.EXAMPLE
    .\Update-CloudflareIPsInAzureNSG.ps1 -ResourceGroupName "RG-Network" -NsgName "NSG-Perimeter" -RuleName "Allow-Cloudflare" -WhatIf

    Shows what would change without actually updating the NSG rule.

.NOTES
    Requires: Az.Accounts, Az.Network PowerShell modules
#>

#Requires -Modules Az.Accounts, Az.Network

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $false)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $false)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $false)]
    [string]$NsgName,

    [Parameter(Mandatory = $false)]
    [string]$RuleName,

    [Parameter(Mandatory = $false)]
    [switch]$UseManagedIdentity,

    [Parameter(Mandatory = $false)]
    [switch]$EnableFileLogging,

    [Parameter(Mandatory = $false)]
    [string]$LogPath = $PSScriptRoot
)

#region CONFIGURATION
$CloudflareIPv4Uri = 'https://www.cloudflare.com/ips-v4'
$TimeStamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$IsAutomationHost = [bool]($PSPrivateMetadata -and $PSPrivateMetadata.JobId)
$FileLoggingEnabled = $EnableFileLogging.IsPresent -and -not [string]::IsNullOrWhiteSpace($LogPath)
$LogFile = $null
if ($FileLoggingEnabled) {
    $LogFile = Join-Path -Path $LogPath -ChildPath "CloudflareNsgUpdate_$TimeStamp.log"
}

# The Information stream (Write-Information) is not reliably surfaced in the Azure Automation
# Streams/Output panel. Verbose and Warning are the most consistently displayed streams across
# Automation runtime versions, so logging is forced to always emit regardless of how the
# runbook/script is invoked.
$VerbosePreference = 'Continue'
#endregion CONFIGURATION

function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SUCCESS')]
        [string]$Level = 'INFO'
    )

    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message

    if ($Level -eq 'WARN' -or $Level -eq 'ERROR') {
        Write-Warning $line
    }
    else {
        Write-Verbose $line
    }

    if ($FileLoggingEnabled -and $LogFile) {
        try {
            Add-Content -Path $LogFile -Value $line -ErrorAction Stop
        }
        catch {
            Write-Warning ("[{0}] [WARN] Failed to write to log file '{1}': {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $LogFile, $_.Exception.Message)
        }
    }
}

function Get-CloudflareIpRanges {
    [CmdletBinding()]
    param()

    $ranges = [System.Collections.Generic.List[string]]::new()

    try {
        Write-Log "Fetching Cloudflare IPv4 ranges from $CloudflareIPv4Uri"
        $response = Invoke-WebRequest -Uri $CloudflareIPv4Uri -UseBasicParsing -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve Cloudflare IP ranges from '$CloudflareIPv4Uri': $($_.Exception.Message)"
    }

    $lines = $response.Content -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
    foreach ($line in $lines) { $ranges.Add($line) }

    $normalizedRanges = Normalize-IpRangeList -Ranges $ranges
    if ($normalizedRanges.Count -eq 0) {
        throw 'Cloudflare IP range retrieval returned no usable prefixes. Aborting without updating the NSG rule.'
    }

    return $normalizedRanges
}

function ConvertTo-CanonicalCidr {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Range
    )

    $trimmed = $Range.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw 'CIDR value is empty.'
    }

    if ($trimmed -notmatch '/') {
        throw "Value '$trimmed' is not in CIDR format (address/prefix)."
    }

    $parts = $trimmed -split '/', 2
    if ($parts.Count -ne 2 -or [string]::IsNullOrWhiteSpace($parts[0]) -or [string]::IsNullOrWhiteSpace($parts[1])) {
        throw "Value '$trimmed' is not in valid CIDR format (address/prefix)."
    }

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) {
        throw "IP address '$($parts[0])' is not valid."
    }

    $prefixLength = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefixLength)) {
        throw "Prefix length '$($parts[1])' is not a valid integer."
    }

    $maxBits = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
    if ($prefixLength -lt 0 -or $prefixLength -gt $maxBits) {
        throw "Prefix length '$prefixLength' is out of range for IP version (0-$maxBits)."
    }

    $bytes = $ip.GetAddressBytes()
    $networkBytes = [byte[]]::new($bytes.Length)
    [Array]::Copy($bytes, $networkBytes, $bytes.Length)

    $wholeBytes = [int][Math]::Floor($prefixLength / 8)
    $remainingBits = $prefixLength % 8

    if ($remainingBits -gt 0 -and $wholeBytes -lt $networkBytes.Length) {
        $maskByte = [byte]((0xFF -shl (8 - $remainingBits)) -band 0xFF)
        $networkBytes[$wholeBytes] = [byte]($networkBytes[$wholeBytes] -band $maskByte)
        for ($i = $wholeBytes + 1; $i -lt $networkBytes.Length; $i++) {
            $networkBytes[$i] = 0
        }
    }
    else {
        for ($i = $wholeBytes; $i -lt $networkBytes.Length; $i++) {
            $networkBytes[$i] = 0
        }
    }

    $networkIp = [System.Net.IPAddress]::new($networkBytes)
    return "$($networkIp.ToString())/$prefixLength"
}

function Normalize-IpRangeList {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]]$Ranges
    )

    $normalizedRanges = foreach ($range in $Ranges) {
        if ([string]::IsNullOrWhiteSpace($range)) {
            continue
        }

        foreach ($item in ($range -split ',')) {
            $normalizedItem = $item.Trim()
            if (-not [string]::IsNullOrWhiteSpace($normalizedItem)) {
                ConvertTo-CanonicalCidr -Range $normalizedItem
            }
        }
    }

    return @($normalizedRanges | Sort-Object -Unique)
}

function Test-IpRangeListsMatch {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$CurrentRanges,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$DesiredRanges
    )

    $current = Normalize-IpRangeList -Ranges $CurrentRanges
    $desired = Normalize-IpRangeList -Ranges $DesiredRanges

    if ($current.Count -ne $desired.Count) { return $false }

    $diff = Compare-Object -ReferenceObject $current -DifferenceObject $desired
    return ($null -eq $diff)
}

try {
    #region Runtime and module diagnostics
    $psVersion = $PSVersionTable.PSVersion.ToString()
    Write-Log "PowerShell runtime version: $psVersion"

    $azAccountsModule = Get-Module -ListAvailable -Name Az.Accounts | Sort-Object Version -Descending | Select-Object -First 1
    $azNetworkModule = Get-Module -ListAvailable -Name Az.Network | Sort-Object Version -Descending | Select-Object -First 1

    if (-not $azAccountsModule -or -not $azNetworkModule) {
        throw "Required modules are missing. Found Az.Accounts: $([bool]$azAccountsModule), Az.Network: $([bool]$azNetworkModule). Import both modules into the Automation Account before running this script."
    }

    Write-Log "Detected Az.Accounts version: $($azAccountsModule.Version)"
    Write-Log "Detected Az.Network version: $($azNetworkModule.Version)"
    #endregion Runtime and module diagnostics

    #region Connect to Azure
    $shouldUseManagedIdentity = $UseManagedIdentity.IsPresent -or $IsAutomationHost
    if ($IsAutomationHost -and -not $UseManagedIdentity.IsPresent) {
        Write-Log "Automation host detected. Managed Identity authentication will be used by default."
    }

    $context = Get-AzContext
    if (-not $context) {
        if ($shouldUseManagedIdentity) {
            Write-Log "No active Az context found. Connecting using Managed Identity..."
            Connect-AzAccount -Identity -ErrorAction Stop | Out-Null
        }
        else {
            Write-Log "No active Az context found. Connecting interactively..."
            Connect-AzAccount -ErrorAction Stop | Out-Null
        }
        $context = Get-AzContext
    }

    if ($SubscriptionId -and $context.Subscription.Id -ne $SubscriptionId) {
        Write-Log "Switching to subscription $SubscriptionId"
        $context = Set-AzContext -SubscriptionId $SubscriptionId -ErrorAction Stop
    }

    Write-Log "Using subscription: $($context.Subscription.Name) ($($context.Subscription.Id))"
    #endregion Connect to Azure

    #region Get current Cloudflare ranges
    $cloudflareRanges = Get-CloudflareIpRanges
    Write-Log "Retrieved $($cloudflareRanges.Count) Cloudflare IPv4 ranges."
    #endregion Get current Cloudflare ranges

    #region Get current NSG rule
    Write-Log "Retrieving NSG '$NsgName' in resource group '$ResourceGroupName'..."
    $nsg = Get-AzNetworkSecurityGroup -Name $NsgName -ResourceGroupName $ResourceGroupName -ErrorAction Stop

    $rule = Get-AzNetworkSecurityRuleConfig -NetworkSecurityGroup $nsg -Name $RuleName -ErrorAction Stop

    $currentRanges = @()
    if ($rule.SourceAddressPrefixes -and $rule.SourceAddressPrefixes.Count -gt 0) {
        $currentRanges = $rule.SourceAddressPrefixes
    }
    elseif ($rule.SourceAddressPrefix -and $rule.SourceAddressPrefix -notin @('*', 'Internet', 'VirtualNetwork', 'AzureLoadBalancer')) {
        $currentRanges = @($rule.SourceAddressPrefix)
    }

    $currentRanges = Normalize-IpRangeList -Ranges $currentRanges

    Write-Log "Rule '$RuleName' currently has $($currentRanges.Count) source address prefix(es)."
    #endregion Get current NSG rule

    #region Compare and update if needed
    $isMatch = Test-IpRangeListsMatch -CurrentRanges $currentRanges -DesiredRanges $cloudflareRanges

    if ($isMatch) {
        Write-Log "NSG rule '$RuleName' already matches Cloudflare's published IP ranges. No update needed." -Level SUCCESS
    }
    else {
        $added = Compare-Object -ReferenceObject $currentRanges -DifferenceObject $cloudflareRanges |
            Where-Object { $_.SideIndicator -eq '=>' } | Select-Object -ExpandProperty InputObject
        $removed = Compare-Object -ReferenceObject $currentRanges -DifferenceObject $cloudflareRanges |
            Where-Object { $_.SideIndicator -eq '<=' } | Select-Object -ExpandProperty InputObject

        Write-Log "NSG rule '$RuleName' is out of date." -Level WARN
        Write-Log "  Previous source address prefix(es) ($($currentRanges.Count)): $($currentRanges -join ', ')" -Level WARN
        Write-Log "  New source address prefix(es) ($($cloudflareRanges.Count)): $($cloudflareRanges -join ', ')" -Level WARN
        if ($added)   { Write-Log "  Ranges to ADD:    $($added -join ', ')" -Level WARN }
        if ($removed) { Write-Log "  Ranges to REMOVE: $($removed -join ', ')" -Level WARN }
        Write-Log "Applying $($cloudflareRanges.Count) normalized prefix value(s) to the NSG rule. The Az cmdlet accepts a string array; GUI-style CSV formatting is not required programmatically."

        $target = "NSG rule '$RuleName' on '$NsgName' ($ResourceGroupName)"
        if ($PSCmdlet.ShouldProcess($target, "Update SourceAddressPrefixes to current Cloudflare IP ranges")) {
            # Set-AzNetworkSecurityRuleConfig rebuilds the entire rule from the parameters supplied,
            # so every other property of the existing rule must be passed back in explicitly or
            # Azure will reject the rule as incomplete (e.g. missing Protocol). This includes
            # preferring the plural (multi-value) property variants when the existing rule uses them,
            # since dropping to the singular variant would silently lose values and fail the same way.
            $ruleParams = @{
                NetworkSecurityGroup = $nsg
                Name                 = $RuleName
                Protocol             = $rule.Protocol
                Access               = $rule.Access
                Direction            = $rule.Direction
                Priority             = $rule.Priority
                SourceAddressPrefix  = $cloudflareRanges
            }

            if ($rule.SourcePortRanges -and $rule.SourcePortRanges.Count -gt 0) {
                $ruleParams['SourcePortRange'] = $rule.SourcePortRanges
            }
            else {
                $ruleParams['SourcePortRange'] = $rule.SourcePortRange
            }

            if ($rule.DestinationPortRanges -and $rule.DestinationPortRanges.Count -gt 0) {
                $ruleParams['DestinationPortRange'] = $rule.DestinationPortRanges
            }
            else {
                $ruleParams['DestinationPortRange'] = $rule.DestinationPortRange
            }

            if ($rule.DestinationAddressPrefixes -and $rule.DestinationAddressPrefixes.Count -gt 0) {
                $ruleParams['DestinationAddressPrefix'] = $rule.DestinationAddressPrefixes
            }
            else {
                $ruleParams['DestinationAddressPrefix'] = $rule.DestinationAddressPrefix
            }

            if ($rule.SourceApplicationSecurityGroups) { $ruleParams['SourceApplicationSecurityGroup'] = $rule.SourceApplicationSecurityGroups }
            if ($rule.DestinationApplicationSecurityGroups) { $ruleParams['DestinationApplicationSecurityGroup'] = $rule.DestinationApplicationSecurityGroups }
            if ($rule.Description) { $ruleParams['Description'] = $rule.Description }

            Set-AzNetworkSecurityRuleConfig @ruleParams -ErrorAction Stop | Out-Null
            Set-AzNetworkSecurityGroup -NetworkSecurityGroup $nsg -Confirm:$false -ErrorAction Stop | Out-Null
            Write-Log "NSG rule '$RuleName' updated successfully with $($cloudflareRanges.Count) Cloudflare IP ranges." -Level SUCCESS
        }
    }
    #endregion Compare and update if needed
}
catch {
    Write-Log "Script failed: $($_.Exception.Message)" -Level ERROR
    throw
}