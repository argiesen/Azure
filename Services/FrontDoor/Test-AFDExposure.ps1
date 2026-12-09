<#
  .SYNOPSIS
    Audits Azure Front Door Standard/Premium profiles: where each domain resolves on the public internet, whether it
    is actually pointed at Front Door, where each origin resolves, and whether the origin can be reached directly
    (bypassing Front Door) on the port Front Door uses to reach it.

    Requires Reader on the Front Door profile(s).

  .DESCRIPTION
    For each Azure Front Door Standard/Premium profile in scope the script:
      1) Reads endpoints, custom domains, routes, origin groups and origins through the ARM REST API.
      2) Resolves every custom domain and endpoint hostname against a public DNS-over-HTTPS resolver (Cloudflare or
         Google), so results reflect public DNS and ignore local hosts files, split-brain DNS and Private DNS zones.
      3) Classifies each custom domain as pointed at Front Door when:
           - its CNAME chain contains the AFD endpoint hostname its route is bound to (Yes),
           - its CNAME chain contains a different *.azurefd.net hostname (Yes - other endpoint),
           - it has no CNAME but its A/AAAA records overlap the bound endpoint's IPs, which is what an apex domain
             using an Azure DNS alias record looks like (Likely - apex/alias),
           - otherwise No.
      4) Resolves each origin hostname publicly and flags private, Private Link and unresolvable origins.
      5) Opens a TCP connection to each public origin IP on the port(s) Front Door forwards to, derived from the
         forwarding protocol of the routes that use the origin group (HttpsOnly -> httpsPort, HttpOnly -> httpPort,
         MatchRequest -> the ports matching the route's accepted protocols).
      6) Optionally (-HttpProbe) sends an HTTP(S) request directly to the origin and records the status code, which
         separates "port open but locked to Front Door" (e.g. 403 from App Service access restrictions or an
         X-Azure-FDID check) from "serves content without Front Door" (2xx/3xx).

    Results are written to the console, returned as an object with Domains and Origins properties, and optionally
    exported to CSV.

    Reachability is tested from the machine running the script. Run it from a host with plain internet egress.
    From a corporate network, egress firewalls can make open origins look closed, and origins that allowlist your
    office egress IPs will look open even when they are closed to everyone else.

  .NOTES
    Name: Test-AFDExposure.ps1
    DateCreated: 2026-12-09
    Author: Andy Giesen (agiesen@compunet.biz)

    Prerequisites: PowerShell 7+, Install-Module Az.Accounts
    Scope: Azure Front Door Standard/Premium (Microsoft.Cdn). Front Door (classic) is not covered.

  .PARAMETER SubscriptionId
    Subscription to query. Defaults to the current Az context.

  .PARAMETER ResourceGroupName
    Limits the query to profiles in this resource group.

  .PARAMETER ProfileName
    Limits the query to this profile name. Requires ResourceGroupName.

  .PARAMETER DnsResolver
    Public DNS-over-HTTPS resolver to use: Cloudflare (default) or Google.

  .PARAMETER TimeoutMs
    TCP connect timeout per IP and port, in milliseconds. Default 3000.

  .PARAMETER HttpProbe
    Also send an HTTP(S) GET directly to each reachable origin and record the status code.

  .PARAMETER IncludeIPv6
    Also test AAAA records for origin reachability. Off by default because many hosts have no IPv6 egress, which
    would report false negatives.

  .PARAMETER OutputDirectory
    Writes AFD-Domains-<timestamp>.csv and AFD-Origins-<timestamp>.csv to this directory.

  .EXAMPLE
    .\Test-AFDExposure.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -ResourceGroupName rg-edge -ProfileName afd-prod

  .EXAMPLE
    .\Test-AFDExposure.ps1 -HttpProbe -OutputDirectory C:\Temp\AFD

    Audits every Front Door Standard/Premium profile in the current subscription and exports CSVs.
#>

#Requires -Version 7.0
#Requires -Modules Az.Accounts

[CmdletBinding()]
param (
    [string]$SubscriptionId,
    [string]$ResourceGroupName,
    [string]$ProfileName,
    [ValidateSet('Cloudflare', 'Google')]
    [string]$DnsResolver = 'Cloudflare',
    [ValidateRange(250, 60000)]
    [int]$TimeoutMs = 3000,
    [switch]$HttpProbe,
    [switch]$IncludeIPv6,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$ApiVersion = '2025-04-15'

if ($ProfileName -and -not $ResourceGroupName) {
    throw 'ProfileName requires ResourceGroupName.'
}

#region Helpers

function Invoke-ArmGet {
    # GET an ARM collection path and follow nextLink. Returns the 'value' items.
    param ([Parameter(Mandatory)][string]$Path)

    $results = [System.Collections.Generic.List[object]]::new()
    $response = Invoke-AzRestMethod -Method GET -Path "$($Path)?api-version=$ApiVersion"
    while ($true) {
        if ($response.StatusCode -ge 400) {
            throw "ARM GET $Path failed ($($response.StatusCode)): $($response.Content)"
        }
        $body = $response.Content | ConvertFrom-Json -Depth 20
        if ($body.value) { $results.AddRange([object[]]$body.value) }
        if (-not $body.nextLink) { break }
        $response = Invoke-AzRestMethod -Method GET -Uri $body.nextLink
    }
    return , $results
}

function Get-ResourceGroupFromId {
    param ([string]$Id)
    if ($Id -match '/resourceGroups/([^/]+)/') { return $Matches[1] }
}

$DnsCache = @{}
function Resolve-PublicDns {
    # Resolves A and AAAA via DNS-over-HTTPS. Returns status, CNAME chain and addresses.
    param ([Parameter(Mandatory)][string]$Name)

    $key = $Name.ToLowerInvariant().TrimEnd('.')
    if ($DnsCache.ContainsKey($key)) { return $DnsCache[$key] }

    $endpoint = if ($DnsResolver -eq 'Google') { 'https://dns.google/resolve' } else { 'https://cloudflare-dns.com/dns-query' }
    $cnames = [System.Collections.Generic.List[string]]::new()
    $ipv4 = [System.Collections.Generic.List[string]]::new()
    $ipv6 = [System.Collections.Generic.List[string]]::new()
    $status = 'NOERROR'
    $errorText = $null

    foreach ($type in 'A', 'AAAA') {
        try {
            $uri = "$($endpoint)?name=$([uri]::EscapeDataString($key))&type=$type"
            $r = Invoke-RestMethod -Uri $uri -Headers @{ accept = 'application/dns-json' } -TimeoutSec 10
        }
        catch {
            $status = 'ERROR'
            $errorText = $_.Exception.Message
            continue
        }

        switch ($r.Status) {
            0 { }
            3 { $status = 'NXDOMAIN' }
            2 { if ($status -eq 'NOERROR') { $status = 'SERVFAIL' } }
            default { if ($status -eq 'NOERROR') { $status = "RCODE$($r.Status)" } }
        }

        foreach ($ans in @($r.Answer)) {
            if (-not $ans) { continue }
            $data = "$($ans.data)".TrimEnd('.')
            switch ($ans.type) {
                5 { if (-not $cnames.Contains($data.ToLowerInvariant())) { $cnames.Add($data.ToLowerInvariant()) } }
                1 { if (-not $ipv4.Contains($data)) { $ipv4.Add($data) } }
                28 { if (-not $ipv6.Contains($data)) { $ipv6.Add($data) } }
            }
        }
    }

    if ($status -eq 'NOERROR' -and $ipv4.Count -eq 0 -and $ipv6.Count -eq 0) { $status = 'NODATA' }

    $result = [PSCustomObject]@{
        Name   = $key
        Status = $status
        CNAMEs = @($cnames)
        IPv4   = @($ipv4)
        IPv6   = @($ipv6)
        Error  = $errorText
    }
    $DnsCache[$key] = $result
    return $result
}

function Test-PrivateIP {
    param ([string]$Address)

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }

    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($ip.IsIPv4MappedToIPv6) { return Test-PrivateIP $ip.MapToIPv4().ToString() }
        $b = $ip.GetAddressBytes()
        return ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or
                (($b[0] -band 0xFE) -eq 0xFC))   # fc00::/7 unique local
    }

    $b = $ip.GetAddressBytes()
    return (
        $b[0] -eq 10 -or
        $b[0] -eq 127 -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)  # CGNAT
    )
}

function Test-TcpPort {
    param ([string]$Address, [int]$Port)

    $client = [System.Net.Sockets.TcpClient]::new([System.Net.IPAddress]::Parse($Address).AddressFamily)
    try {
        $task = $client.ConnectAsync($Address, $Port)
        if ($task.Wait($TimeoutMs)) { return $client.Connected }
        return $false
    }
    catch { return $false }
    finally { $client.Dispose() }
}

function Invoke-OriginHttpProbe {
    param ([string]$HostName, [int]$Port, [string]$Scheme, [string]$HostHeader)

    $hostPart = if ($HostName -match ':') { "[$HostName]" } else { $HostName }   # bare IPv6 literal
    $uri = "$($Scheme)://$($hostPart):$Port/"
    $params = @{
        Uri                  = $uri
        Method               = 'GET'
        TimeoutSec           = [math]::Max(1, [math]::Ceiling($TimeoutMs / 1000) * 2)
        MaximumRedirection   = 0
        SkipHttpErrorCheck   = $true
        SkipCertificateCheck = $true
        UseBasicParsing      = $true
        ErrorAction          = 'Stop'
    }
    if ($HostHeader -and $HostHeader -ne $HostName) { $params.Headers = @{ Host = $HostHeader } }

    try {
        $r = Invoke-WebRequest @params
        return "$($Scheme.ToUpper()) $Port -> $([int]$r.StatusCode)"
    }
    catch {
        $code = $_.Exception.Response.StatusCode
        if ($code) { return "$($Scheme.ToUpper()) $Port -> $([int]$code)" }
        return "$($Scheme.ToUpper()) $Port -> error: $($_.Exception.Message)"
    }
}

function Get-RouteForwardPorts {
    # Returns @(@{Scheme;PortProperty}) for one route's forwarding protocol.
    param ($Route)

    $fwd = $Route.properties.forwardingProtocol
    $accepted = @($Route.properties.supportedProtocols)
    switch ($fwd) {
        'HttpsOnly' { return @('https') }
        'HttpOnly' { return @('http') }
        default {
            # MatchRequest: Front Door uses the same scheme the client used
            $schemes = @()
            if ($accepted -contains 'Https') { $schemes += 'https' }
            if ($accepted -contains 'Http') { $schemes += 'http' }
            if (-not $schemes) { $schemes = @('https', 'http') }
            return $schemes
        }
    }
}

#endregion

#region Connect

$context = Get-AzContext
if (-not $context) {
    Connect-AzAccount | Out-Null
    $context = Get-AzContext
}
if ($SubscriptionId -and $context.Subscription.Id -ne $SubscriptionId) {
    $context = Set-AzContext -SubscriptionId $SubscriptionId
}
$SubscriptionId = $context.Subscription.Id
Write-Host "Subscription: $($context.Subscription.Name) ($SubscriptionId)" -ForegroundColor Cyan

#endregion

#region Inventory

if ($ProfileName) {
    $resp = Invoke-AzRestMethod -Method GET -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Cdn/profiles/$($ProfileName)?api-version=$ApiVersion"
    if ($resp.StatusCode -ge 400) { throw "Profile $ProfileName not found: $($resp.Content)" }
    $profiles = @($resp.Content | ConvertFrom-Json -Depth 20)
}
elseif ($ResourceGroupName) {
    $profiles = Invoke-ArmGet "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.Cdn/profiles"
}
else {
    $profiles = Invoke-ArmGet "/subscriptions/$SubscriptionId/providers/Microsoft.Cdn/profiles"
}

$profiles = @($profiles | Where-Object { $_.sku.name -in 'Standard_AzureFrontDoor', 'Premium_AzureFrontDoor' })
if (-not $profiles) {
    Write-Warning 'No Azure Front Door Standard/Premium profiles found in scope.'
    return
}

$domainResults = [System.Collections.Generic.List[object]]::new()
$originResults = [System.Collections.Generic.List[object]]::new()

foreach ($afd in $profiles) {
    $profileRg = Get-ResourceGroupFromId $afd.id
    Write-Host "`nProfile: $($afd.name) [$($afd.sku.name)] in $profileRg" -ForegroundColor Cyan

    $endpoints = Invoke-ArmGet "$($afd.id)/afdEndpoints"
    $customDomains = Invoke-ArmGet "$($afd.id)/customDomains"
    $originGroups = Invoke-ArmGet "$($afd.id)/originGroups"

    # Routes per endpoint, keyed for reverse lookups
    $routes = [System.Collections.Generic.List[object]]::new()
    foreach ($ep in $endpoints) {
        foreach ($rt in (Invoke-ArmGet "$($ep.id)/routes")) {
            $routes.Add([PSCustomObject]@{ Endpoint = $ep; Route = $rt })
        }
    }

    #region Domains

    # Endpoint default hostnames are included so you can see the expected Front Door resolution alongside custom domains
    $domainTargets = @()
    foreach ($ep in $endpoints) {
        $domainTargets += [PSCustomObject]@{
            Type          = 'Endpoint'
            Name          = $ep.name
            HostName      = $ep.properties.hostName
            Validation    = 'n/a'
            BoundEndpoint = @($ep)
            Routes        = @($routes | Where-Object { $_.Endpoint.id -eq $ep.id -and $_.Route.properties.linkToDefaultDomain -eq 'Enabled' })
        }
    }
    foreach ($cd in $customDomains) {
        $cdId = $cd.id.ToLowerInvariant()
        $cdRoutes = @($routes | Where-Object { @($_.Route.properties.customDomains.id | ForEach-Object { "$_".ToLowerInvariant() }) -contains $cdId })
        $domainTargets += [PSCustomObject]@{
            Type          = 'CustomDomain'
            Name          = $cd.name
            HostName      = $cd.properties.hostName
            Validation    = $cd.properties.domainValidationState
            BoundEndpoint = @($cdRoutes.Endpoint | Sort-Object id -Unique)
            Routes        = $cdRoutes
        }
    }

    foreach ($d in $domainTargets) {
        Write-Verbose "Resolving domain $($d.HostName)"
        $dns = Resolve-PublicDns $d.HostName
        $endpointHosts = @($d.BoundEndpoint | ForEach-Object { $_.properties.hostName.ToLowerInvariant() })

        $pointed = 'No'
        $detail = $null
        if ($d.Type -eq 'Endpoint') {
            $pointed = if ($dns.Status -eq 'NOERROR') { 'n/a (AFD endpoint)' } else { "Endpoint does not resolve ($($dns.Status))" }
        }
        elseif ($dns.Status -eq 'NXDOMAIN') {
            $pointed = 'No (NXDOMAIN)'
        }
        elseif ($dns.Status -ne 'NOERROR') {
            $pointed = "Unknown ($($dns.Status))"
            $detail = $dns.Error
        }
        elseif ($endpointHosts | Where-Object { $dns.CNAMEs -contains $_ }) {
            $pointed = 'Yes'
        }
        elseif ($other = $dns.CNAMEs | Where-Object { $_ -like '*.azurefd.net' } | Select-Object -First 1) {
            $pointed = 'Yes - other endpoint'
            $detail = "CNAME to $other, which is not the endpoint this domain's route is bound to"
        }
        elseif (-not $dns.CNAMEs -and $endpointHosts) {
            $epIps = @($endpointHosts | ForEach-Object { $r = Resolve-PublicDns $_; $r.IPv4 + $r.IPv6 })
            $overlap = @(($dns.IPv4 + $dns.IPv6) | Where-Object { $epIps -contains $_ })
            if ($overlap) {
                $pointed = 'Likely - apex/alias'
                $detail = 'No CNAME; A/AAAA records match the bound endpoint IPs (Azure DNS alias or static A record)'
            }
        }

        if ($d.Type -eq 'CustomDomain' -and -not $d.Routes) {
            $detail = (@($detail, 'Domain is not associated with any route') | Where-Object { $_ }) -join '; '
        }

        $domainResults.Add([PSCustomObject]@{
                Profile           = $afd.name
                Type              = $d.Type
                Name              = $d.Name
                HostName          = $d.HostName
                ValidationState   = $d.Validation
                BoundEndpoints    = $endpointHosts -join ', '
                Routes            = (@($d.Routes | ForEach-Object { "$($_.Endpoint.name)/$($_.Route.name)" }) -join ', ')
                DnsStatus         = $dns.Status
                CNAMEChain        = $dns.CNAMEs -join ' -> '
                IPv4              = $dns.IPv4 -join ', '
                IPv6              = $dns.IPv6 -join ', '
                PointedAtAFD      = $pointed
                Notes             = $detail
            })
    }

    #endregion

    #region Origins

    foreach ($og in $originGroups) {
        $ogRoutes = @($routes | Where-Object { "$($_.Route.properties.originGroup.id)".ToLowerInvariant() -eq $og.id.ToLowerInvariant() })
        $schemes = @($ogRoutes | ForEach-Object { Get-RouteForwardPorts $_.Route } | Sort-Object -Unique)
        if (-not $schemes) { $schemes = @('https', 'http') }   # unused origin group: test both

        foreach ($origin in (Invoke-ArmGet "$($og.id)/origins")) {
            $p = $origin.properties
            $hostName = $p.hostName
            Write-Verbose "Testing origin $hostName"

            $ports = @($schemes | ForEach-Object {
                    [PSCustomObject]@{ Scheme = $_; Port = if ($_ -eq 'https') { [int]$p.httpsPort } else { [int]$p.httpPort } }
                })

            $notes = [System.Collections.Generic.List[string]]::new()
            $privateLink = $null
            if ($p.sharedPrivateLinkResource) {
                $plId = $p.sharedPrivateLinkResource.privateLink.id
                $privateLink = "$($p.sharedPrivateLinkResource.status) ($(($plId -split '/')[-1]))"
            }
            if (-not $ogRoutes) { $notes.Add('Origin group not used by any route; tested HTTP and HTTPS ports') }

            # Resolve (or accept an IP literal)
            $parsed = $null
            if ([System.Net.IPAddress]::TryParse($hostName, [ref]$parsed)) {
                $dns = [PSCustomObject]@{
                    Status = 'IP literal'; CNAMEs = @()
                    IPv4   = @(if ($parsed.AddressFamily -eq 'InterNetwork') { $hostName })
                    IPv6   = @(if ($parsed.AddressFamily -eq 'InterNetworkV6') { $hostName })
                }
            }
            else {
                $dns = Resolve-PublicDns $hostName
            }

            if ($dns.CNAMEs | Where-Object { $_ -like 'privatelink.*' -or $_ -like '*.privatelink.*' }) {
                $notes.Add('Public CNAME chain includes a privatelink zone')
            }
            if ($dns.CNAMEs | Where-Object { $_ -like '*.azurefd.net' }) {
                $notes.Add('Origin resolves to another Front Door endpoint')
            }

            $testIps = @($dns.IPv4) + @(if ($IncludeIPv6) { $dns.IPv6 })
            $publicIps = @($testIps | Where-Object { $_ -and -not (Test-PrivateIP $_) })
            $privateIps = @($testIps | Where-Object { $_ -and (Test-PrivateIP $_) })
            if ($privateIps) { $notes.Add("Private IPs in public DNS: $($privateIps -join ', ')") }

            # TCP reachability per port
            $portResults = @()
            $anyOpen = $false
            foreach ($pt in $ports) {
                $open = @($publicIps | Where-Object { Test-TcpPort -Address $_ -Port $pt.Port })
                if ($open) { $anyOpen = $true }
                $portResults += [PSCustomObject]@{ Scheme = $pt.Scheme; Port = $pt.Port; OpenOn = $open }
            }

            $httpResults = @()
            if ($HttpProbe -and $anyOpen) {
                foreach ($pr in ($portResults | Where-Object { $_.OpenOn })) {
                    $httpResults += Invoke-OriginHttpProbe -HostName $hostName -Port $pr.Port -Scheme $pr.Scheme -HostHeader $p.originHostHeader
                }
            }

            # Overall assessment
            $exposure =
            if ($dns.Status -notin 'NOERROR', 'IP literal') { "Not resolvable ($($dns.Status))" }
            elseif (-not $publicIps -and $privateIps) { 'Not exposed (private IP only)' }
            elseif (-not $publicIps) { 'Not tested (no public IPv4; use -IncludeIPv6)' }
            elseif (-not $anyOpen) { 'Not reachable (TCP closed/filtered)' }
            elseif ($HttpProbe) {
                $codes = @($httpResults | ForEach-Object { if ($_ -match '-> (\d{3})$') { [int]$Matches[1] } })
                if ($codes | Where-Object { $_ -lt 400 }) { 'EXPOSED (serves HTTP directly)' }
                elseif ($codes) { 'Reachable (TCP open, HTTP refused/4xx-5xx)' }
                else { 'Reachable (TCP open, HTTP probe failed)' }
            }
            else { 'Reachable (TCP open)' }

            if ($privateLink -and $anyOpen) { $notes.Add('Private Link origin is also reachable on its public endpoint; consider disabling public network access') }

            $originResults.Add([PSCustomObject]@{
                    Profile          = $afd.name
                    OriginGroup      = $og.name
                    Origin           = $origin.name
                    HostName         = $hostName
                    OriginHostHeader = $p.originHostHeader
                    Enabled          = $p.enabledState
                    UsedByRoutes     = (@($ogRoutes | ForEach-Object { "$($_.Endpoint.name)/$($_.Route.name) [$($_.Route.properties.forwardingProtocol)]" }) -join ', ')
                    PrivateLink      = $privateLink
                    DnsStatus        = $dns.Status
                    CNAMEChain       = $dns.CNAMEs -join ' -> '
                    IPv4             = $dns.IPv4 -join ', '
                    IPv6             = $dns.IPv6 -join ', '
                    PortsTested      = (@($portResults | ForEach-Object { "$($_.Scheme)/$($_.Port)" }) -join ', ')
                    OpenPorts        = (@($portResults | Where-Object { $_.OpenOn } | ForEach-Object { "$($_.Port) on $($_.OpenOn -join '/')" }) -join '; ')
                    HttpProbe        = $httpResults -join '; '
                    Exposure         = $exposure
                    Notes            = $notes -join '; '
                })
        }
    }

    #endregion
}

#endregion

#region Output

Write-Host "`nDomains" -ForegroundColor Cyan
$domainResults | Format-Table Profile, Type, HostName, PointedAtAFD, DnsStatus, CNAMEChain, IPv4 -AutoSize -Wrap | Out-Host

Write-Host 'Origins' -ForegroundColor Cyan
$originResults | Format-Table Profile, OriginGroup, HostName, PortsTested, OpenPorts, HttpProbe, Exposure -AutoSize -Wrap | Out-Host

if ($OutputDirectory) {
    if (-not (Test-Path $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $domainCsv = Join-Path $OutputDirectory "AFD-Domains-$stamp.csv"
    $originCsv = Join-Path $OutputDirectory "AFD-Origins-$stamp.csv"
    $domainResults | Export-Csv -Path $domainCsv -NoTypeInformation
    $originResults | Export-Csv -Path $originCsv -NoTypeInformation
    Write-Host "Exported:`n  $domainCsv`n  $originCsv" -ForegroundColor Green
}

[PSCustomObject]@{
    Domains = $domainResults
    Origins = $originResults
}

#endregion
