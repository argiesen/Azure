<#
  .SYNOPSIS
    Audits Azure Front Door Standard/Premium profiles: where each domain resolves on the public internet, whether it
    is actually pointed at Front Door, where each origin resolves, and whether the origin can be reached directly
    (bypassing Front Door) on the port Front Door uses to reach it.

    Requires Reader on the Front Door profile(s).

  .DESCRIPTION
    For each Azure Front Door Standard/Premium profile in scope the script:
      1) Reads endpoints, custom domains, routes, origin groups and origins through the ARM REST API.
      2) Resolves every custom domain and endpoint hostname against a public resolver (Google by default) using
         DNS-over-HTTPS, so results reflect public DNS and ignore local hosts files, split-brain DNS and Private DNS
         zones. If DoH is blocked, it falls back to classic DNS against the same provider (Resolve-DnsName on
         Windows, dig elsewhere).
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
      6) Sends a raw HTTP(S) GET directly to the origin IP (SNI and Host set to the origin host header, as Front
         Door does) and records the status line, Server header and certificate issuer. This separates "port open
         but locked to Front Door" (e.g. 403 from App Service access restrictions or an X-Azure-FDID check) from
         "serves content without Front Door" (2xx/3xx).

    Networks with TLS decryption
      The script assumes it may be running behind a firewall or proxy that decrypts TLS, and runs three controls
      before testing origins:
        - Direct egress: TCP to 8.8.8.8:443 must succeed, or every origin would falsely show as unreachable.
        - TLS inspection: the certificate presented for dns.google is checked. If it is not issued by Google Trust
          Services, the presented issuer is recorded and any origin probe that returns the same issuer is marked
          as inspected.
        - TCP spoofing: for every port tested, a connection to 192.0.2.1 (TEST-NET-1, never routed) is attempted.
          If it succeeds, the network is completing TCP handshakes on behalf of remote hosts on that port, so TCP
          results on that port are discarded and the HTTP probe decides the result.
      Under inspection, a 2xx/3xx still means the origin served content to this network. A 4xx may be a proxy
      block page and a 502/503/504 usually means the proxy could not reach the origin; both are annotated.

    Output is one row per path: domain -> public DNS -> AFD endpoint/route -> origin group/origin -> origin public
    DNS -> reachability. A Path column summarizes each row on one line. Domains not attached to a route and origin
    groups no route uses get their own rows, so nothing is dropped.

    Reachability is tested from the machine running the script. Origins that allowlist this network's egress IPs
    will look open even when they are closed to everyone else. For an authoritative answer, run it from a host
    outside the corporate network.

  .NOTES
    Name: Test-AFDExposure.ps1
    DateCreated: 2026-12-09
    Author: Andy Giesen

    Prerequisites: PowerShell 7+, Install-Module Az.Accounts; Install-Module ImportExcel (for -OutputDirectory)
    Scope: Azure Front Door Standard/Premium (Microsoft.Cdn). Front Door (classic) is not covered.

  .PARAMETER SubscriptionId
    Subscription to query. Defaults to the current Az context.

  .PARAMETER ResourceGroupName
    Limits the query to profiles in this resource group.

  .PARAMETER ProfileName
    Limits the query to this profile name. Requires ResourceGroupName.

  .PARAMETER DnsResolver
    Public resolver to use: Google (default, dns.google / 8.8.8.8) or Cloudflare (cloudflare-dns.com / 1.1.1.1).

  .PARAMETER TimeoutMs
    TCP connect timeout per IP and port, in milliseconds. HTTP reads use twice this. Default 3000.

  .PARAMETER SkipHttpProbe
    Do not send HTTP requests to origins. TCP results on ports where the network spoofs handshakes are then
    reported as Unknown.

  .PARAMETER IncludeIPv6
    Also test AAAA records for origin reachability. Off by default because many hosts have no IPv6 egress, which
    would report false negatives.

  .PARAMETER OutputDirectory
    Writes one Excel workbook per profile to this directory, named AFD-<ProfileName>-<timestamp>.xlsx, with four
    sheets: Summary (run details, exposure and domain counts, exposed origins), Paths (one row per
    domain-to-origin path), Domains and Origins. Requires the ImportExcel module, which is
    checked before the scan starts.

  .EXAMPLE
    .\Test-AFDExposure.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -ResourceGroupName rg-edge -ProfileName afd-prod

  .EXAMPLE
    .\Test-AFDExposure.ps1 -OutputDirectory C:\Temp\AFD

    Audits every Front Door Standard/Premium profile in the current subscription and writes a workbook per profile.
#>

#Requires -Version 7.0
#Requires -Modules Az.Accounts

[CmdletBinding()]
param (
    [string]$SubscriptionId,
    [string]$ResourceGroupName,
    [string]$ProfileName,
    [ValidateSet('Google', 'Cloudflare')]
    [string]$DnsResolver = 'Google',
    [ValidateRange(250, 60000)]
    [int]$TimeoutMs = 3000,
    [switch]$SkipHttpProbe,
    [switch]$IncludeIPv6,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$ApiVersion = '2025-04-15'

if ($ProfileName -and -not $ResourceGroupName) {
    throw 'ProfileName requires ResourceGroupName.'
}
if ($OutputDirectory) {
    # Fail before the scan, not after it
    if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
        throw 'OutputDirectory requires the ImportExcel module: Install-Module ImportExcel -Scope CurrentUser'
    }
    Import-Module ImportExcel
}

#region Helpers

$script:DnsCache = @{}
$script:DohFailed = $false
$script:TlsInterceptIssuer = $null
$script:SpoofedPorts = @{}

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

function New-DnsResult {
    param ($Name, $Status, $CNAMEs, $IPv4, $IPv6, $ErrorText, $Source)

    if ($Status -eq 'NOERROR' -and -not $IPv4 -and -not $IPv6) { $Status = 'NODATA' }
    [PSCustomObject]@{
        Name   = $Name
        Status = $Status
        CNAMEs = @($CNAMEs | Select-Object -Unique)
        IPv4   = @($IPv4 | Select-Object -Unique)
        IPv6   = @($IPv6 | Select-Object -Unique)
        Error  = $ErrorText
        Source = $Source
    }
}

function Resolve-DohDns {
    # DNS-over-HTTPS (JSON API). Throws on transport failure so the caller can fall back.
    param ([string]$Name)

    $endpoint = if ($DnsResolver -eq 'Google') { 'https://dns.google/resolve' } else { 'https://cloudflare-dns.com/dns-query' }
    $cnames = @(); $ipv4 = @(); $ipv6 = @(); $status = 'NOERROR'

    foreach ($type in 'A', 'AAAA') {
        $uri = "$($endpoint)?name=$([uri]::EscapeDataString($Name))&type=$type"
        $r = Invoke-RestMethod -Uri $uri -Headers @{ accept = 'application/dns-json' } -TimeoutSec 10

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
                5 { $cnames += $data.ToLowerInvariant() }
                1 { $ipv4 += $data }
                28 { $ipv6 += $data }
            }
        }
    }
    New-DnsResult $Name $status $cnames $ipv4 $ipv6 $null "DoH ($DnsResolver)"
}

function Resolve-ClassicDns {
    # Port 53 straight to the public resolver, bypassing the local resolver.
    param ([string]$Name)

    $server = if ($DnsResolver -eq 'Google') { '8.8.8.8' } else { '1.1.1.1' }
    $cnames = @(); $ipv4 = @(); $ipv6 = @(); $status = 'NOERROR'; $err = $null

    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        foreach ($type in 'A', 'AAAA') {
            try {
                $recs = Resolve-DnsName -Name $Name -Type $type -Server $server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop
            }
            catch {
                $code = $_.Exception.NativeErrorCode
                if ($code -eq 9003) { $status = 'NXDOMAIN' }
                elseif ($code -eq 9501) { }   # no records of this type
                else { $status = 'ERROR'; $err = $_.Exception.Message }
                continue
            }
            foreach ($rec in ($recs | Where-Object { "$($_.Section)" -eq 'Answer' })) {
                switch ("$($rec.Type)") {
                    'CNAME' { $cnames += "$($rec.NameHost)".TrimEnd('.').ToLowerInvariant() }
                    'A' { $ipv4 += "$($rec.IPAddress)" }
                    'AAAA' { $ipv6 += "$($rec.IPAddress)" }
                }
            }
        }
        return New-DnsResult $Name $status $cnames $ipv4 $ipv6 $err "DNS @$server"
    }

    if (Get-Command dig -ErrorAction SilentlyContinue) {
        foreach ($type in 'A', 'AAAA') {
            $out = @(& dig "@$server" $Name $type +noall +answer +comments +time=3 +tries=1 2>&1)
            if ($out -match 'status: NXDOMAIN') { $status = 'NXDOMAIN' }
            elseif ($out -match 'status: SERVFAIL') { $status = 'SERVFAIL' }
            elseif (-not ($out -match 'status: NOERROR')) { $status = 'ERROR'; $err = ($out -join ' ').Trim() }
            foreach ($line in $out) {
                if ($line -match '^\s*;' -or -not "$line".Trim()) { continue }
                $f = "$line" -split '\s+'
                if ($f.Count -lt 5) { continue }
                switch ($f[3]) {
                    'CNAME' { $cnames += $f[4].TrimEnd('.').ToLowerInvariant() }
                    'A' { $ipv4 += $f[4] }
                    'AAAA' { $ipv6 += $f[4] }
                }
            }
        }
        return New-DnsResult $Name $status $cnames $ipv4 $ipv6 $err "DNS @$server"
    }

    New-DnsResult $Name 'ERROR' @() @() @() 'DoH failed and neither Resolve-DnsName nor dig is available' 'none'
}

function Resolve-PublicDns {
    param ([Parameter(Mandatory)][string]$Name)

    $key = $Name.ToLowerInvariant().TrimEnd('.')
    if ($script:DnsCache.ContainsKey($key)) { return $script:DnsCache[$key] }

    $result = $null
    if (-not $script:DohFailed) {
        try { $result = Resolve-DohDns $key }
        catch {
            $script:DohFailed = $true
            Write-Warning ("DNS-over-HTTPS to $DnsResolver failed ($($_.Exception.Message)). This is common where the " +
                'firewall blocks encrypted DNS or the TLS inspection CA is not trusted by PowerShell. Falling back to classic DNS.')
        }
    }
    if (-not $result) { $result = Resolve-ClassicDns $key }

    $script:DnsCache[$key] = $result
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

function Test-SpoofedPort {
    # True if the local network completes TCP handshakes for an unroutable address on this port,
    # which means TCP "open" results on this port say nothing about the real destination.
    param ([int]$Port)

    if (-not $script:SpoofedPorts.ContainsKey($Port)) {
        $script:SpoofedPorts[$Port] = Test-TcpPort -Address '192.0.2.1' -Port $Port
        if ($script:SpoofedPorts[$Port]) {
            Write-Warning "This network completes TCP handshakes to 192.0.2.1:$Port (transparent proxy). TCP results on port $Port are ignored; the HTTP probe decides."
        }
    }
    return $script:SpoofedPorts[$Port]
}

function Invoke-RawHttpProbe {
    # Raw HTTP(S) GET to a specific IP over a direct socket. Avoids local DNS, system proxy settings and
    # certificate validation, and captures the certificate actually presented so TLS inspection is visible.
    param ([string]$Address, [int]$Port, [string]$Scheme, [string]$Sni, [string]$HostHeader)

    $res = [ordered]@{
        Address = $Address; Port = $Port; Scheme = $Scheme; StatusCode = $null; StatusLine = $null; Server = $null
        CertSubject = $null; CertIssuer = $null; Intercepted = $false; Error = $null
    }
    $client = [System.Net.Sockets.TcpClient]::new([System.Net.IPAddress]::Parse($Address).AddressFamily)
    $client.ReceiveTimeout = $TimeoutMs * 2
    $client.SendTimeout = $TimeoutMs * 2
    $stream = $null
    try {
        if (-not $client.ConnectAsync($Address, $Port).Wait($TimeoutMs)) { throw 'TCP connect timed out' }
        $stream = $client.GetStream()

        if ($Scheme -eq 'https') {
            $ssl = [System.Net.Security.SslStream]::new($stream, $false, [System.Net.Security.RemoteCertificateValidationCallback] { $true })
            $ssl.AuthenticateAsClient($Sni)
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
            $res.CertSubject = $cert.Subject
            $res.CertIssuer = $cert.Issuer
            if ($script:TlsInterceptIssuer -and $cert.Issuer -eq $script:TlsInterceptIssuer) { $res.Intercepted = $true }
            $stream = $ssl
        }

        $req = "GET / HTTP/1.1`r`nHost: $HostHeader`r`nUser-Agent: Test-AFDExposure/1.0`r`nAccept: */*`r`nConnection: close`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($req)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()

        $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::ASCII)
        $line = $reader.ReadLine()
        if ($line -notmatch '^HTTP/\d(?:\.\d)?\s+(\d{3})') { throw "Unexpected response: $line" }
        $res.StatusCode = [int]$Matches[1]
        $res.StatusLine = $line.Trim()
        for ($i = 0; $i -lt 100; $i++) {
            $h = $reader.ReadLine()
            if (-not $h) { break }
            if ($h -match '^Server:\s*(.+)$') { $res.Server = $Matches[1].Trim() }
        }
    }
    catch { $res.Error = $_.Exception.GetBaseException().Message }
    finally {
        if ($stream) { $stream.Dispose() }
        $client.Dispose()
    }
    return [PSCustomObject]$res
}

function Get-ExposureCategory {
    param ([string]$Exposure)

    switch -Regex ($Exposure) {
        '^$' { 'No origin' }
        '^EXPOSED' { 'Exposed' }
        '^Reachable' { 'Reachable' }
        '^(Not exposed|Not reachable|Likely not)' { 'Not reachable' }
        default { 'Unknown / not tested' }
    }
}

function Get-ExposureSummary {
    # Builds the Summary sheet tables for one profile. Origins are counted once each; Paths counts every
    # domain-to-origin path, so an exposed origin behind three domains is 1 origin and 3 paths.
    param ($AfdProfile, $Paths, $Domains, $Origins, $RunInfo)

    $order = 'Exposed', 'Reachable', 'Unknown / not tested', 'Not reachable', 'No origin'

    $runRows = foreach ($k in $RunInfo.Keys) { [PSCustomObject]@{ Item = $k; Value = "$($RunInfo[$k])" } }
    $runRows = @([PSCustomObject]@{ Item = 'Profile'; Value = "$($AfdProfile.name) [$($AfdProfile.sku.name)]" }) + @($runRows)

    $exposureRows = foreach ($cat in $order) {
        $catOrigins = @($Origins | Where-Object { (Get-ExposureCategory $_.Exposure) -eq $cat })
        $catPaths = @($Paths | Where-Object { (Get-ExposureCategory $_.Exposure) -eq $cat })
        if (-not $catOrigins -and -not $catPaths -and $cat -ne 'Exposed') { continue }   # always show Exposed, even at 0
        $detail = @($catOrigins.Exposure) + @($catPaths.Exposure) | Where-Object { $_ } | Sort-Object -Unique
        [PSCustomObject]@{
            Category = $cat
            Origins  = $catOrigins.Count
            Paths    = $catPaths.Count
            Detail   = $(if ($cat -eq 'No origin') { 'Custom domain with no route, or route to an empty origin group' } else { $detail -join '; ' })
        }
    }
    $exposureRows = @($exposureRows) + [PSCustomObject]@{
        Category = 'Total'; Origins = @($Origins).Count; Paths = @($Paths).Count; Detail = $null
    }

    $customDomains = @($Domains | Where-Object Type -eq 'CustomDomain')
    $domainRows = @($customDomains | Group-Object PointedAtAFD | Sort-Object Count -Descending | ForEach-Object {
            [PSCustomObject]@{ PointedAtAFD = $_.Name; Domains = $_.Count }
        }) + [PSCustomObject]@{ PointedAtAFD = 'Total'; Domains = $customDomains.Count }

    $exposed = @($Origins | Where-Object { (Get-ExposureCategory $_.Exposure) -eq 'Exposed' } | ForEach-Object {
            $o = $_
            $viaDomains = @($Paths | Where-Object { $_.OriginHost -eq $o.HostName -and $_.Origin -eq $o.Origin -and $_.Domain } |
                    ForEach-Object Domain | Sort-Object -Unique)
            [PSCustomObject]@{
                OriginGroup = $o.OriginGroup
                Origin      = $o.Origin
                HostName    = $o.HostName
                OpenPorts   = $o.OpenPorts
                Domains     = $(if ($viaDomains) { $viaDomains -join ', ' } else { '(none: origin group not used by any route)' })
            }
        })

    [PSCustomObject]@{ RunInfo = $runRows; Exposure = @($exposureRows); Domains = $domainRows; ExposedOrigins = $exposed }
}

function Format-Probe {
    param ($Probe)

    $s = "$($Probe.Scheme)/$($Probe.Port) @$($Probe.Address) -> "
    $s += if ($Probe.StatusLine) { $Probe.StatusLine } else { "error: $($Probe.Error)" }
    if ($Probe.Server) { $s += " [Server: $($Probe.Server)]" }
    if ($Probe.CertIssuer) { $s += " [Issuer: $($Probe.CertIssuer)]" }
    if ($Probe.Intercepted) { $s += ' (TLS inspected)' }
    return $s
}

function Join-Resolution {
    param ([string]$Chain, [string]$IPv4, [string]$IPv6, [string]$Status)

    $ips = if ($IPv4) { $IPv4 } else { $IPv6 }
    $parts = @($Chain, $ips) | Where-Object { $_ }
    if (-not $parts) { return "($Status)" }
    return $parts -join ' -> '
}

function New-PathRow {
    # One row per domain -> route -> origin. Any of Domain, RoutePair, Origin may be null.
    param ($ProfileName, $Domain, $RoutePair, $OriginGroupName, $Origin)

    $rt = $RoutePair.Route
    $domainRes = if ($Domain) { Join-Resolution $Domain.CNAMEChain $Domain.IPv4 $Domain.IPv6 $Domain.DnsStatus }
    $originRes = if ($Origin.DnsStatus -eq 'IP literal') { 'IP literal' }
    elseif ($Origin) { Join-Resolution $Origin.CNAMEChain $Origin.IPv4 $Origin.IPv6 $Origin.DnsStatus }
    $patterns = @($rt.properties.patternsToMatch) -join ','

    $hops = @()
    $hops += if ($Domain) { "$($Domain.HostName) [$domainRes] (AFD: $($Domain.PointedAtAFD))" } else { '(no domain)' }
    $hops += if ($RoutePair) { "$($RoutePair.Endpoint.name)/$($rt.name) $patterns" } else { '(no route)' }
    if ($OriginGroupName) {
        $hops += if ($Origin) { "$OriginGroupName/$($Origin.Origin)" } else { "$OriginGroupName (no origins)" }
    }
    if ($Origin) {
        $hops += "$($Origin.HostName) [$originRes]"
        $hops += $Origin.Exposure
    }

    [PSCustomObject]@{
        Profile            = $ProfileName
        Path               = $hops -join ' => '
        Domain             = $Domain.HostName
        DomainType         = $Domain.Type
        DomainResolvesTo   = $domainRes
        PointedAtAFD       = $Domain.PointedAtAFD
        Endpoint           = $RoutePair.Endpoint.properties.hostName
        Route              = $rt.name
        RoutePatterns      = $patterns
        RouteEnabled       = $rt.properties.enabledState
        ForwardingProtocol = $rt.properties.forwardingProtocol
        OriginGroup        = $OriginGroupName
        Origin             = $Origin.Origin
        OriginHost         = $Origin.HostName
        OriginHostHeader   = $Origin.OriginHostHeader
        OriginEnabled      = $Origin.Enabled
        PrivateLink        = $Origin.PrivateLink
        OriginResolvesTo   = $originRes
        PortsTested        = $Origin.PortsTested
        OpenPorts          = $Origin.OpenPorts
        HttpProbe          = $Origin.HttpProbe
        Exposure           = $Origin.Exposure
        Notes              = (@($Domain.Notes, $Origin.Notes) | Where-Object { $_ }) -join '; '
    }
}

function Get-RouteForwardSchemes {
    param ($Route)

    $accepted = @($Route.properties.supportedProtocols)
    switch ($Route.properties.forwardingProtocol) {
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

#region Network preflight

Write-Host 'Network preflight' -ForegroundColor Cyan
$directEgress = Test-TcpPort -Address '8.8.8.8' -Port 443
if (-not $directEgress) {
    Write-Warning ('Direct TCP to 8.8.8.8:443 failed, so this host likely has no direct internet egress (explicit proxy only). ' +
        'Origin reachability will be reported as Unknown. Run from a host with direct egress.')
}
else {
    $control = Invoke-RawHttpProbe -Address '8.8.8.8' -Port 443 -Scheme https -Sni 'dns.google' -HostHeader 'dns.google'
    if ($control.CertIssuer -and $control.CertIssuer -notmatch 'Google Trust Services') {
        $script:TlsInterceptIssuer = $control.CertIssuer
        Write-Warning "TLS inspection detected. dns.google was presented a certificate issued by: $($control.CertIssuer)"
    }
    elseif ($control.Error) {
        Write-Warning "TLS control to dns.google failed: $($control.Error)"
    }
    else {
        Write-Host '  Direct egress OK; no TLS inspection seen on 443.'
    }
}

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
$pathResults = [System.Collections.Generic.List[object]]::new()

foreach ($afd in $profiles) {
    $profileRg = Get-ResourceGroupFromId $afd.id
    Write-Host "`nProfile: $($afd.name) [$($afd.sku.name)] in $profileRg" -ForegroundColor Cyan

    $endpoints = Invoke-ArmGet "$($afd.id)/afdEndpoints"
    $customDomains = Invoke-ArmGet "$($afd.id)/customDomains"
    $originGroups = Invoke-ArmGet "$($afd.id)/originGroups"

    $domainPairs = [System.Collections.Generic.List[object]]::new()
    $originsByGroup = @{}
    $routes = [System.Collections.Generic.List[object]]::new()
    foreach ($ep in $endpoints) {
        foreach ($rt in (Invoke-ArmGet "$($ep.id)/routes")) {
            $routes.Add([PSCustomObject]@{ Endpoint = $ep; Route = $rt })
        }
    }

    #region Domains

    # Endpoint default hostnames are included so the expected Front Door resolution sits next to the custom domains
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

        $dr = [PSCustomObject]@{
                Profile         = $afd.name
                Type            = $d.Type
                Name            = $d.Name
                HostName        = $d.HostName
                ValidationState = $d.Validation
                BoundEndpoints  = $endpointHosts -join ', '
                Routes          = (@($d.Routes | ForEach-Object { "$($_.Endpoint.name)/$($_.Route.name)" }) -join ', ')
                DnsSource       = $dns.Source
                DnsStatus       = $dns.Status
                CNAMEChain      = $dns.CNAMEs -join ' -> '
                IPv4            = $dns.IPv4 -join ', '
                IPv6            = $dns.IPv6 -join ', '
                PointedAtAFD    = $pointed
                Notes           = $detail
            }
        $domainResults.Add($dr)
        $domainPairs.Add([PSCustomObject]@{ Target = $d; Result = $dr })
    }

    #endregion

    #region Origins

    foreach ($og in $originGroups) {
        $ogRoutes = @($routes | Where-Object { "$($_.Route.properties.originGroup.id)".ToLowerInvariant() -eq $og.id.ToLowerInvariant() })
        $schemes = @($ogRoutes | ForEach-Object { Get-RouteForwardSchemes $_.Route } | Sort-Object -Unique)
        if (-not $schemes) { $schemes = @('https', 'http') }   # unused origin group: test both

        foreach ($origin in (Invoke-ArmGet "$($og.id)/origins")) {
            $p = $origin.properties
            $hostName = $p.hostName
            $hostHeader = if ($p.originHostHeader) { $p.originHostHeader } else { $hostName }
            Write-Verbose "Testing origin $hostName"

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
                    Status = 'IP literal'; CNAMEs = @(); Source = 'n/a'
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

            # TCP and HTTP per port
            $portResults = @()
            $probes = @()
            if ($directEgress -and $publicIps) {
                foreach ($scheme in $schemes) {
                    $port = if ($scheme -eq 'https') { [int]$p.httpsPort } else { [int]$p.httpPort }
                    $spoofed = Test-SpoofedPort $port
                    $open = @($publicIps | Where-Object { Test-TcpPort -Address $_ -Port $port })
                    $portResults += [PSCustomObject]@{ Scheme = $scheme; Port = $port; OpenOn = $open; Spoofed = $spoofed }

                    if (-not $SkipHttpProbe -and ($open -or $spoofed)) {
                        $target = if ($open) { $open[0] } else { $publicIps[0] }
                        $probes += Invoke-RawHttpProbe -Address $target -Port $port -Scheme $scheme -Sni $hostHeader -HostHeader $hostHeader
                    }
                    if (-not $open -and $port -notin 80, 443) {
                        $notes.Add("Port $port closed from here; egress filtering on this network can cause a false negative")
                    }
                }
            }

            $anySpoofed = [bool]($portResults | Where-Object Spoofed)
            $realOpen = [bool]($portResults | Where-Object { $_.OpenOn -and -not $_.Spoofed })
            $served = @($probes | Where-Object { $_.StatusCode -and $_.StatusCode -lt 400 })
            $refused = @($probes | Where-Object { $_.StatusCode -ge 400 -and $_.StatusCode -notin 502, 503, 504 })
            $gateway = @($probes | Where-Object { $_.StatusCode -in 502, 503, 504 })
            $inspected = [bool]($probes | Where-Object Intercepted)

            $exposure =
            if ($dns.Status -notin 'NOERROR', 'IP literal') { "Not resolvable ($($dns.Status))" }
            elseif (-not $publicIps -and $privateIps) { 'Not exposed (private IP only)' }
            elseif (-not $publicIps) { 'Not tested (no public IPv4; use -IncludeIPv6)' }
            elseif (-not $directEgress) { 'Unknown (no direct egress from this host)' }
            elseif ($served) { 'EXPOSED (origin served HTTP directly)' }
            elseif ($refused -and ($realOpen -or $inspected)) {
                if ($inspected) { 'Reachable, HTTP 4xx (may be inspection proxy block page)' }
                else { 'Reachable (TCP open, HTTP 4xx)' }
            }
            elseif ($gateway -and ($anySpoofed -or $inspected)) { 'Likely not reachable (proxy returned 502/503/504)' }
            elseif ($realOpen -and $gateway) { 'Reachable (TCP open, HTTP 5xx)' }
            elseif ($realOpen -and $SkipHttpProbe) { 'Reachable (TCP open)' }
            elseif ($realOpen) { 'Reachable (TCP open, HTTP probe failed)' }
            elseif ($anySpoofed -and $SkipHttpProbe) { 'Unknown (network spoofs TCP; HTTP probe skipped)' }
            elseif ($anySpoofed) { 'Likely not reachable (proxy could not complete request)' }
            else { 'Not reachable (TCP closed/filtered)' }

            if ($privateLink -and $exposure -match '^(EXPOSED|Reachable)') {
                $notes.Add('Private Link origin is also reachable on its public endpoint; consider disabling public network access')
            }

            $or = [PSCustomObject]@{
                    Profile          = $afd.name
                    OriginGroup      = $og.name
                    Origin           = $origin.name
                    HostName         = $hostName
                    OriginHostHeader = $p.originHostHeader
                    Enabled          = $p.enabledState
                    UsedByRoutes     = (@($ogRoutes | ForEach-Object { "$($_.Endpoint.name)/$($_.Route.name) [$($_.Route.properties.forwardingProtocol)]" }) -join ', ')
                    PrivateLink      = $privateLink
                    DnsSource        = $dns.Source
                    DnsStatus        = $dns.Status
                    CNAMEChain       = $dns.CNAMEs -join ' -> '
                    IPv4             = $dns.IPv4 -join ', '
                    IPv6             = $dns.IPv6 -join ', '
                    PortsTested      = (@($portResults | ForEach-Object { "$($_.Scheme)/$($_.Port)" + $(if ($_.Spoofed) { ' (TCP spoofed)' }) }) -join ', ')
                    OpenPorts        = (@($portResults | Where-Object { $_.OpenOn -and -not $_.Spoofed } | ForEach-Object { "$($_.Port) on $($_.OpenOn -join '/')" }) -join '; ')
                    HttpProbe        = (@($probes | ForEach-Object { Format-Probe $_ }) -join '; ')
                    Exposure         = $exposure
                    Notes            = $notes -join '; '
                }
            $originResults.Add($or)
            $ogKey = $og.id.ToLowerInvariant()
            if (-not $originsByGroup.ContainsKey($ogKey)) { $originsByGroup[$ogKey] = [System.Collections.Generic.List[object]]::new() }
            $originsByGroup[$ogKey].Add($or)
        }
    }

    #endregion

    #region Paths

    foreach ($pair in $domainPairs) {
        $d = $pair.Target
        if (-not $d.Routes) {
            # Endpoint default hostnames with no linked route carry no traffic; skip them
            if ($d.Type -eq 'CustomDomain') { $pathResults.Add((New-PathRow $afd.name $pair.Result $null $null $null)) }
            continue
        }
        foreach ($rp in $d.Routes) {
            $ogKey = "$($rp.Route.properties.originGroup.id)".ToLowerInvariant()
            $og = $originGroups | Where-Object { $_.id.ToLowerInvariant() -eq $ogKey } | Select-Object -First 1
            $ogName = if ($og) { $og.name } else { ($ogKey -split '/')[-1] }
            if ($originsByGroup.ContainsKey($ogKey)) {
                foreach ($or in $originsByGroup[$ogKey]) { $pathResults.Add((New-PathRow $afd.name $pair.Result $rp $ogName $or)) }
            }
            else {
                $pathResults.Add((New-PathRow $afd.name $pair.Result $rp $ogName $null))
            }
        }
    }

    # Origin groups no route uses: still reachable from the internet, so still worth reporting
    foreach ($og in $originGroups) {
        $ogKey = $og.id.ToLowerInvariant()
        if ($routes | Where-Object { "$($_.Route.properties.originGroup.id)".ToLowerInvariant() -eq $ogKey }) { continue }
        if ($originsByGroup.ContainsKey($ogKey)) {
            foreach ($or in $originsByGroup[$ogKey]) { $pathResults.Add((New-PathRow $afd.name $null $null $og.name $or)) }
        }
    }

    #endregion
}

#endregion

#region Output

Write-Host "`nPaths" -ForegroundColor Cyan
foreach ($row in ($pathResults | Sort-Object Profile, Domain, Route)) {
    $color = switch (Get-ExposureCategory $row.Exposure) {
        'Exposed' { 'Red' }
        'Reachable' { 'Yellow' }
        'Not reachable' { 'Green' }
        default { 'Gray' }
    }
    $title = if ($row.Domain) { "$($row.Domain)  (AFD: $($row.PointedAtAFD))" } else { '(no domain)' }
    Write-Host "`n[$($row.Profile)] $title" -ForegroundColor White
    if ($row.Domain) { Write-Host "  DNS     $($row.DomainResolvesTo)" }
    Write-Host ("  Route   " + $(if ($row.Route) { "$($row.Endpoint) / $($row.Route) $($row.RoutePatterns) [$($row.ForwardingProtocol)]" } else { '(no route)' }))
    if ($row.OriginGroup) {
        Write-Host ("  Origin  $($row.OriginGroup) / " + $(if ($row.Origin) { "$($row.Origin)  $($row.OriginHost) -> $($row.OriginResolvesTo)" } else { '(no origins)' }))
    }
    if ($row.PortsTested) { Write-Host "  Ports   $($row.PortsTested)$(if ($row.OpenPorts) { "  open: $($row.OpenPorts)" })" }
    if ($row.HttpProbe) { Write-Host "  Probe   $($row.HttpProbe)" }
    if ($row.Exposure) { Write-Host "  Result  $($row.Exposure)" -ForegroundColor $color }
    if ($row.Notes) { Write-Host "  Notes   $($row.Notes)" -ForegroundColor DarkGray }
}

if ($OutputDirectory) {
    if (-not (Test-Path $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    $spoofed = @($script:SpoofedPorts.Keys | Where-Object { $script:SpoofedPorts[$_] } | Sort-Object)
    $runInfo = [ordered]@{
        Subscription      = "$($context.Subscription.Name) ($SubscriptionId)"
        RunAt             = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
        RunFrom           = [System.Net.Dns]::GetHostName()
        DnsSource         = (@($domainResults.DnsSource) + @($originResults.DnsSource) | Where-Object { $_ -and $_ -ne 'n/a' } | Sort-Object -Unique) -join ', '
        DirectEgress      = $(if ($directEgress) { 'Yes' } else { 'No (origin results are Unknown)' })
        TlsInspection     = $(if ($script:TlsInterceptIssuer) { "Detected: $script:TlsInterceptIssuer" } else { 'Not detected' })
        TcpSpoofedPorts   = $(if ($spoofed) { $spoofed -join ', ' } else { 'None' })
        HttpProbe         = $(if ($SkipHttpProbe) { 'Skipped' } else { 'On' })
    }
    $invalid = [regex]::Escape(-join [System.IO.Path]::GetInvalidFileNameChars())

    foreach ($afdName in ($profiles.name | Sort-Object -Unique)) {
        $safeName = $afdName -replace "[$invalid]", '_'
        $xlsx = Join-Path $OutputDirectory "AFD-$safeName-$stamp.xlsx"

        $sheets = [ordered]@{
            Paths   = @($pathResults | Where-Object Profile -eq $afdName | Sort-Object Domain, Route)
            Domains = @($domainResults | Where-Object Profile -eq $afdName)
            Origins = @($originResults | Where-Object Profile -eq $afdName)
        }

        # Summary sheet first: stacked tables, each with its own table name
        $summary = Get-ExposureSummary -AfdProfile ($profiles | Where-Object name -eq $afdName | Select-Object -First 1) `
            -Paths $sheets.Paths -Domains $sheets.Domains -Origins $sheets.Origins -RunInfo $runInfo
        $summaryRow = 1
        foreach ($block in @(
                @{ Name = 'RunInfo'; Rows = $summary.RunInfo; Title = 'Run' },
                @{ Name = 'ExposureCounts'; Rows = $summary.Exposure; Title = 'Origin exposure' },
                @{ Name = 'DomainCounts'; Rows = $summary.Domains; Title = 'Custom domains pointed at Front Door' },
                @{ Name = 'ExposedOrigins'; Rows = $summary.ExposedOrigins; Title = 'Exposed origins' })) {
            if (-not $block.Rows) { continue }
            $params = @{
                Path          = $xlsx
                WorksheetName = 'Summary'
                StartRow      = $summaryRow + 1
                TableName     = $block.Name
                TableStyle    = 'Light9'
                AutoSize      = $true
            }
            if ($block.Name -eq 'ExposureCounts') {
                $range = 'A{0}:A{1}' -f ($summaryRow + 2), ($summaryRow + 1 + $block.Rows.Count)
                $params.ConditionalText = @(
                    New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'Exposed' -BackgroundColor LightPink -ConditionalTextColor DarkRed
                    New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'Reachable' -BackgroundColor LightYellow -ConditionalTextColor DarkGoldenrod
                    New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'Not reachable' -BackgroundColor LightGreen -ConditionalTextColor DarkGreen
                )
            }
            $pkg = $block.Rows | Export-Excel @params -PassThru
            $ws = $pkg.Workbook.Worksheets['Summary']
            $ws.Cells[$summaryRow, 1].Value = $block.Title
            $ws.Cells[$summaryRow, 1].Style.Font.Bold = $true
            $ws.Cells[$summaryRow, 1].Style.Font.Size = 12
            Close-ExcelPackage $pkg
            $summaryRow += $block.Rows.Count + 4
        }

        foreach ($sheet in $sheets.Keys) {
            $rows = $sheets[$sheet]
            if (-not $rows) { continue }

            $common = @{
                Path          = $xlsx
                WorksheetName = $sheet
                TableName     = $sheet
                TableStyle    = 'Medium2'
                AutoSize      = $true
                FreezeTopRow  = $true
            }

            # Color verdict columns. BeginsWith keeps "Not reachable" from matching "Reachable".
            $cols = @($rows[0].PSObject.Properties.Name)
            $conditional = @()
            $exposureIdx = $cols.IndexOf('Exposure')
            if ($exposureIdx -ge 0) {
                $range = '{0}2:{0}{1}' -f (Get-ExcelColumnName ($exposureIdx + 1)).ColumnName, ($rows.Count + 1)
                $conditional += New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'EXPOSED' -BackgroundColor LightPink -ConditionalTextColor DarkRed
                $conditional += New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'Reachable' -BackgroundColor LightYellow -ConditionalTextColor DarkGoldenrod
                foreach ($ok in 'Not exposed', 'Not reachable', 'Likely not') {
                    $conditional += New-ConditionalText -Range $range -ConditionalType BeginsWith -Text $ok -BackgroundColor LightGreen -ConditionalTextColor DarkGreen
                }
            }
            $afdIdx = $cols.IndexOf('PointedAtAFD')
            if ($afdIdx -ge 0) {
                $range = '{0}2:{0}{1}' -f (Get-ExcelColumnName ($afdIdx + 1)).ColumnName, ($rows.Count + 1)
                $conditional += New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'No' -BackgroundColor LightPink -ConditionalTextColor DarkRed
                $conditional += New-ConditionalText -Range $range -ConditionalType BeginsWith -Text 'Yes - other' -BackgroundColor LightYellow -ConditionalTextColor DarkGoldenrod
            }
            if ($conditional) { $common.ConditionalText = $conditional }

            $pkg = $rows | Export-Excel @common -PassThru
            # Cap very wide columns (Path, HttpProbe, Notes) and wrap them instead
            $ws = $pkg.Workbook.Worksheets[$sheet]
            for ($c = 1; $c -le $ws.Dimension.End.Column; $c++) {
                $col = $ws.Column($c)
                if ($col.Width -gt 80) { $col.Width = 80; $col.Style.WrapText = $true }
            }
            Close-ExcelPackage $pkg
        }
        Write-Host "Exported: $xlsx" -ForegroundColor Green
    }
}

# Paths is the joined view; Domains and Origins hold the same data unduplicated for scripting
[PSCustomObject]@{
    Paths   = $pathResults
    Domains = $domainResults
    Origins = $originResults
}

#endregion
