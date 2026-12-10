<#
  .SYNOPSIS
    Adds a new "site" to an existing Azure Front Door Standard/Premium profile, including custom domain(s), origin group, route, and WAF association.

    Requires the 'CDN Contributor' role on the AFD profile.

  .DESCRIPTION
    This script is designed to automate the process of adding a new "site" to an existing Azure Front Door Standard/Premium profile. A "site" in this context includes custom domain(s), an origin group with an origin, a route on an existing endpoint, and association with a WAF security policy.

    The script performs the following steps:
      1) Adds one or more custom domains to an existing AFD endpoint.
      2) Creates a new origin group and origin for the primary domain.
      3) Creates a new route on the specified endpoint that forwards traffic to the new origin group, and associates the custom domain with this route.
      4) Associates the custom domain with an existing WAF security policy.

    Note: The script assumes that the AFD profile and endpoint already exist, and that you have an existing WAF policy to associate with. It does not create these resources.

  .NOTES
    Name: New-AFDSite.ps1
    DateCreated: 2026-02-23
    Author: Andy Giesen (agiesen@compunet.biz)

    Prerequisites: PowerShell 7+, Install-Module Az

  .PARAMETER SubscriptionId
    The subscription ID where the AFD profile exists.

  .PARAMETER ResourceGroupName
    The resource group name of the AFD profile.

  .PARAMETER ProfileName
    The name of the existing AFD profile.

  .PARAMETER EndpointName
    The name of the existing AFD endpoint to which the route will be added.

  .PARAMETER SecurityPolicyName
    The name of the existing WAF security policy to associate with the custom domain.

  .PARAMETER PrimaryDomainName
    The primary custom domain name to add (e.g. "www.contoso.com"). This domain will be used to create the origin and route.
    
  .PARAMETER CustomDomainName
    An array of custom domain names to add (e.g. "www.contoso.com", "contoso.com"). These domains will be associated with the route and WAF policy.

  .PARAMETER OriginHostName
    The backend host name or IP address Front Door forwards to (e.g. "app-contoso-web.azurewebsites.net").
    If omitted, it is derived from the primary domain by inserting "-origin" after the first label: "www.contoso.com" becomes "www-origin.contoso.com".

  .PARAMETER OriginHostHeader
    The Host header Front Door sends to the origin, and the name it uses for TLS SNI and certificate validation.
    Defaults to OriginHostName. Set it when the origin serves the site under a different name than the one Front Door
    connects to, for example an IP address origin or a load balancer serving "www.contoso.com".

  .PARAMETER HealthProbeEnabled
    Enables the origin group health probe (HTTPS GET / every 60 seconds). Leave off for single-origin groups.
#>

#Requires -Version 7.0

param (
    [Parameter(Mandatory = $true)]
    [string]$SubscriptionId,
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,
    [Parameter(Mandatory = $true)]
    [string]$ProfileName,
    [Parameter(Mandatory = $true)]
    [string]$EndpointName,
    [Parameter(Mandatory = $true)]
    [string]$SecurityPolicyName,
    [Parameter(Mandatory = $true)]
    [string]$PrimaryDomainName,
    [Parameter(Mandatory = $true)]
    [string[]]$CustomDomainName,
    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$')]
    [string]$OriginHostName,
    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$')]
    [string]$OriginHostHeader,
    [Parameter(Mandatory = $false)]
    [switch]$HealthProbeEnabled
)

$ErrorActionPreference = "Stop"

# Validate DNS name format for primary domain and custom domains
# Set all domains to lowercase to avoid casing issues with lookups and comparisons
$CustomDomainName = $CustomDomainName.ToLower()
$PrimaryDomainName = $PrimaryDomainName.ToLower()

# Check if custom domain names contains primary domain
# if not add primary domain to the list of custom domains
if (-not ($CustomDomainName -contains $PrimaryDomainName)) {
    $CustomDomainName += $PrimaryDomainName
}

# Origin group + origin to create
$OriginGroupName        = $PrimaryDomainName.Replace(".", "-") + "-origin-group"
$OriginName             = $PrimaryDomainName.Replace(".", "-") + "-origin"
if ([string]::IsNullOrWhiteSpace($OriginHostName)) {
    # Default convention: www.contoso.com -> www-origin.contoso.com
    $OriginHostName     = $PrimaryDomainName.Substring(0, $PrimaryDomainName.IndexOf(".")) + "-origin" + $PrimaryDomainName.Substring($PrimaryDomainName.IndexOf("."))
}
$OriginHostName         = $OriginHostName.ToLower()   # backend hostname
if ([string]::IsNullOrWhiteSpace($OriginHostHeader)) {
    $OriginHostHeader   = $OriginHostName             # usually same as origin hostname
}
$OriginHostHeader       = $OriginHostHeader.ToLower()
$OriginHttpPort         = 80
$OriginHttpsPort        = 443
$OriginPriority         = 1
$OriginWeight           = 1000

# Route to create on existing endpoint
$RouteName              = $PrimaryDomainName.Replace(".", "-") + "-route"
$PatternsToMatch        = @("/*")

# If you don't want the script to *attempt* discovery, set this explicitly:
$WafPolicyId            = ""  # e.g. "/subscriptions/.../resourceGroups/.../providers/Microsoft.Network/frontdoorWebApplicationFirewallPolicies/<wafName>"

# -----------------------------
# Connect / Context
# -----------------------------
# Check if already connected to the right subscription, otherwise connect
try {
    $context = Get-AzContext

    if (-not $context -or $context.Subscription.Id -ne $SubscriptionId) {
        $null = Connect-AzAccount -Subscription $SubscriptionId | Out-Null
    }
} catch {
  Write-Host "Failed to connect to Azure subscription '$SubscriptionId'. Please verify the subscription ID is correct and you have access to it." -ForegroundColor Red
  return
}

# -----------------------------
# Verify resource group, AFD profile, endpoint, and security policy resources exist
# -----------------------------
try { $null = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction Stop }
catch { Write-Host "Resource group '$ResourceGroupName' not found in subscription '$SubscriptionId'. Please verify the resource group exists and you have access to it." -ForegroundColor Red; return }

try { $null = Get-AzFrontDoorCdnProfile -ResourceGroupName $ResourceGroupName -ProfileName $ProfileName -ErrorAction Stop }
catch { Write-Host "Profile '$ProfileName' not found in resource group '$ResourceGroupName'. Please verify the profile exists and you have access to it." -ForegroundColor Red; return }

try { $null = Get-AzFrontDoorCdnEndpoint -ResourceGroupName $ResourceGroupName -ProfileName $ProfileName -EndpointName $EndpointName -ErrorAction Stop }
catch { Write-Host "Endpoint '$EndpointName' not found in profile '$ProfileName'. Please verify the endpoint exists and you have access to it." -ForegroundColor Red; return }

try { $null = Get-AzFrontDoorCdnSecurityPolicy -ResourceGroupName $ResourceGroupName -ProfileName $ProfileName -Name $SecurityPolicyName -ErrorAction Stop }
catch { Write-Host "Security policy '$SecurityPolicyName' not found in profile '$ProfileName'. Please verify the security policy exists and you have access to it." -ForegroundColor Red; return }

Write-Host "Successfully connected to subscription and verified resources."

# -----------------------------
# 1) Add a custom domain to the existing AFD profile
# -----------------------------
# Get endpoint
$endpoint = Get-AzFrontDoorCdnEndpoint `
  -ResourceGroupName $ResourceGroupName `
  -ProfileName       $ProfileName `
  -EndpointName      $EndpointName

$DnsRecords = @()
$customDomains = @()

foreach ($domain in $CustomDomainName) {
    #Write-Host "Processing custom domain: $domain"
    $checkCustomDomain = Get-AzFrontDoorCdnCustomDomain `
      -ResourceGroupName $ResourceGroupName `
      -ProfileName $ProfileName `
      -ErrorAction SilentlyContinue | `
      Where-Object { $_.HostName -eq $domain }

    if ($null -ne $checkCustomDomain) {
      $customDomain = $checkCustomDomain
      $customDomains += $customDomain

      # Collect DNS records for output to validate then migrate the domain:
      $DnsRecords += [PSCustomObject]@{
        TxtRecord           = "_dnsauth." + $customDomain.HostName
        TxtValue            = $customDomain.ValidationPropertyValidationToken
        CnameRecord         = $customDomain.HostName
        CnameValue          = $endpoint.HostName
      }

      Write-Host "Custom domain already exists: $($checkCustomDomain.Name) ($domain)"
    } else {
      $customDomain = New-AzFrontDoorCdnCustomDomain `
        -ResourceGroupName $ResourceGroupName `
        -ProfileName       $ProfileName `
        -CustomDomainName  $domain.Replace(".", "-") `
        -HostName          $domain

      # Collect DNS records for output to validate then migrate the domain:
      $DnsRecords += [PSCustomObject]@{
        TxtRecord           = "_dnsauth." + $customDomain.HostName
        TxtValue            = $customDomain.ValidationPropertyValidationToken
        CnameRecord         = $customDomain.HostName
        CnameValue          = $endpoint.HostName
      }

      Write-Host "Created custom domain: $($customDomain.Name) ($domain)"
      $customDomains += $customDomain
    }
}

# -----------------------------
# 2) Create origin group + origin
# -----------------------------
$checkOriginGroup = Get-AzFrontDoorCdnOriginGroup `
  -ResourceGroupName $ResourceGroupName `
  -ProfileName       $ProfileName `
  -OriginGroupName   $OriginGroupName `
  -ErrorAction SilentlyContinue

if ($null -ne $checkOriginGroup) {
    $originGroup = $checkOriginGroup
    Write-Host "Origin group already exists: $($checkOriginGroup.Name)"

    # Existing origins are not modified; flag a mismatch so new -OriginHostName/-OriginHostHeader values are not silently ignored
    $existingOrigin = Get-AzFrontDoorCdnOrigin `
      -ResourceGroupName $ResourceGroupName `
      -ProfileName       $ProfileName `
      -OriginGroupName   $OriginGroupName `
      -OriginName        $OriginName `
      -ErrorAction SilentlyContinue
    if ($null -ne $existingOrigin -and $existingOrigin.HostName -ne $OriginHostName) {
        Write-Warning "Existing origin '$OriginName' points to '$($existingOrigin.HostName)', not '$OriginHostName'. It was not changed; update it in the portal or with Update-AzFrontDoorCdnOrigin."
    }
    if ($null -ne $existingOrigin -and $existingOrigin.OriginHostHeader -ne $OriginHostHeader) {
        Write-Warning "Existing origin '$OriginName' sends host header '$($existingOrigin.OriginHostHeader)', not '$OriginHostHeader'. It was not changed; update it in the portal or with Update-AzFrontDoorCdnOrigin."
    }
} else {
    $healthProbe = New-AzFrontDoorCdnOriginGroupHealthProbeSettingObject `
      -ProbeIntervalInSecond 60 `
      -ProbePath "/" `
      -ProbeProtocol "Https" `
      -ProbeRequestType "GET"

    $loadBalancing = New-AzFrontDoorCdnOriginGroupLoadBalancingSettingObject `
      -AdditionalLatencyInMillisecond 50 `
      -SampleSize 4 `
      -SuccessfulSamplesRequired 3

    if ($HealthProbeEnabled) {
        $originGroup = New-AzFrontDoorCdnOriginGroup `
          -ResourceGroupName  $ResourceGroupName `
          -ProfileName        $ProfileName `
          -OriginGroupName    $OriginGroupName `
          -HealthProbeSetting $healthProbe `
          -LoadBalancingSetting $loadBalancing
    } else {
        $originGroup = New-AzFrontDoorCdnOriginGroup `
          -ResourceGroupName  $ResourceGroupName `
          -ProfileName        $ProfileName `
          -OriginGroupName    $OriginGroupName `
          -LoadBalancingSetting $loadBalancing
    }


    Write-Host "Created origin group: $($originGroup.Name)"

    $origin = New-AzFrontDoorCdnOrigin `
      -ResourceGroupName   $ResourceGroupName `
      -ProfileName         $ProfileName `
      -OriginGroupName     $OriginGroupName `
      -OriginName          $OriginName `
      -HostName            $OriginHostName `
      -OriginHostHeader    $OriginHostHeader `
      -HttpPort            $OriginHttpPort `
      -HttpsPort           $OriginHttpsPort `
      -Priority            $OriginPriority `
      -Weight              $OriginWeight

    Write-Host "Created origin: $($origin.Name) ($OriginHostName, host header $OriginHostHeader)"
}

# -----------------------------
# 3) Create a route on an existing endpoint and attach the origin group
#    Also attach the custom domain to the route.
# -----------------------------
$checkRoute = Get-AzFrontDoorCdnRoute `
  -ResourceGroupName $ResourceGroupName `
  -ProfileName       $ProfileName `
  -EndpointName      $EndpointName `
  -ErrorAction SilentlyContinue | `
  Where-Object { $_.Name -eq $RouteName }

if ($null -ne $checkRoute) {
  Write-Host "Route already exists: $($checkRoute.Name)"
} else {
  $customDomainRef = @()
  foreach ($domainId in $customDomains) {
    $customDomainRef += New-AzFrontDoorCdnResourceReferenceObject -Id $domainId.Id
  }  

  $route = New-AzFrontDoorCdnRoute `
    -ResourceGroupName     $ResourceGroupName `
    -ProfileName           $ProfileName `
    -EndpointName          $EndpointName `
    -Name                  $RouteName `
    -OriginGroupId         $originGroup.Id `
    -PatternsToMatch       $PatternsToMatch `
    -SupportedProtocol     @("Http","Https") `
    -ForwardingProtocol    "MatchRequest" `
    -HttpsRedirect         "Enabled" `
    -EnabledState          "Enabled" `
    -CustomDomain          $customDomainRef

  Write-Host "Created route: $($route.Name) on endpoint: $EndpointName"
}

# -----------------------------
# 4) Associate the custom domain to an existing security policy
#    (WAF security policy associations are "domain + patterns".)
# -----------------------------
$secPolicy = Get-AzFrontDoorCdnSecurityPolicy `
  -ResourceGroupName $ResourceGroupName `
  -ProfileName       $ProfileName `
  -Name              $SecurityPolicyName

# Try to discover WAF Policy ID if not provided
if ([string]::IsNullOrWhiteSpace($WafPolicyId)) {
  # Depending on Az.Cdn version, this property shape can vary; we try a couple common paths.
  $WafPolicyId =
    $secPolicy.Parameter.WafPolicyId `
    ?? $secPolicy.Parameters.WafPolicyId `
    ?? $secPolicy.Properties.Parameters.WafPolicyId

  if ([string]::IsNullOrWhiteSpace($WafPolicyId)) {
    throw "Couldn't discover WafPolicyId from security policy '$SecurityPolicyName'. Set `$WafPolicyId explicitly."
  }
}

# Preserve existing associations if present, then add ours
$existingAssociations =
  $secPolicy.Parameter.Association `
  ?? $secPolicy.Parameters.Association `
  ?? $secPolicy.Properties.Parameters.Association

if ($null -eq $existingAssociations) { $existingAssociations = @() }

$updatedAssociations = @()
$updatedAssociations += $existingAssociations

foreach ($domainId in $customDomains) {
  if ($existingAssociations -match $domainId.HostName) { 
    Write-Host "Custom domain is already associated with security policy: $SecurityPolicyName ($($domainId.HostName))"
    continue
  }

  # Build new association for the CUSTOM DOMAIN (note: Domain takes Id references)
  $newAssociation = New-AzFrontDoorCdnSecurityPolicyWebApplicationFirewallAssociationObject `
    -PatternsToMatch @("/*") `
    -Domain @(@{ Id = $domainId.Id })
  $updatedAssociations += $newAssociation
  $addedAssociation = $true

  Write-Host "Associating domain to security policy: $SecurityPolicyName ($($domainId.HostName))"
}

if ($addedAssociation) {
  $updateWafParams = New-AzFrontDoorCdnSecurityPolicyWebApplicationFirewallParametersObject `
    -Association $updatedAssociations `
    -WafPolicyId $WafPolicyId

  $updatedPolicy = Update-AzFrontDoorCdnSecurityPolicy `
    -ResourceGroupName $ResourceGroupName `
    -ProfileName       $ProfileName `
    -Name              $SecurityPolicyName `
    -Parameter         $updateWafParams

  Write-Host "Updated security policy: $($updatedPolicy.Name)"
}

Write-Host
Write-Host "DNS records to first validate then migrate the domain(s):"
$DnsRecords | Format-Table -AutoSize
