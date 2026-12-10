# Azure Front Door

Scripts for onboarding sites to Azure Front Door Standard/Premium and auditing what is actually reachable once they are live.

| Script | Purpose | Changes resources | Minimum role |
|---|---|---|---|
| [New-AFDSite.ps1](New-AFDSite.ps1) | Adds a site (custom domains, origin group, origin, route, WAF association) to an existing profile | Yes | CDN Contributor on the profile |
| [Test-AFDExposure.ps1](Test-AFDExposure.ps1) | Checks where domains and origins resolve publicly, whether domains point at Front Door, and whether origins can be reached directly | No | Reader on the profile |

Both scripts target Front Door Standard/Premium (`Microsoft.Cdn/profiles`). Front Door (classic) is not supported.

## Typical workflow

1. Run `New-AFDSite.ps1` to add the site to the profile.
2. Create the DNS records it prints and wait for domain validation to complete.
3. Lock the origin down to Front Door (see [Restricting origins](#restricting-origins)).
4. Run `Test-AFDExposure.ps1` to confirm each domain resolves to Front Door and each origin refuses direct traffic.

## New-AFDSite.ps1

Adds a new site to an existing profile and endpoint. The profile, endpoint, and WAF security policy must already exist; the script does not create them.

### Requirements

- PowerShell 7 or later (the script uses the `??` operator)
- Az module (`Install-Module Az`), specifically Az.Accounts, Az.Resources, and Az.Cdn
- CDN Contributor on the Front Door profile

### What it creates

| Resource | Name | Settings |
|---|---|---|
| Custom domain (one per entry in `-CustomDomainName`) | Host name with dots replaced by dashes, for example `www-contoso-com` | Existing domains are reused |
| Origin group | `<primary-domain>-origin-group` | Load balancing: 4 samples, 3 required, 50 ms latency. Health probe (HTTPS GET `/` every 60 seconds) only with `-HealthProbeEnabled` |
| Origin | `<primary-domain>-origin` | Ports 80 and 443, priority 1, weight 1000 |
| Route on the endpoint | `<primary-domain>-route` | Pattern `/*`, accepts HTTP and HTTPS, forwarding protocol MatchRequest, HTTPS redirect enabled |
| WAF association | Added to the existing security policy | Pattern `/*` for each custom domain; existing associations are preserved |

The origin host name comes from `-OriginHostName`. If it is omitted, it is derived from the primary domain by inserting `-origin` after the first label: `www.contoso.com` becomes `www-origin.contoso.com`. That name must resolve to the backend before traffic will flow.

The origin host header comes from `-OriginHostHeader` and defaults to the origin host name. Front Door sends it as the Host header and uses it for TLS SNI and certificate validation, so the origin's certificate must cover it. Set it when Front Door connects to one name but the origin serves the site under another, for example an IP address origin or a shared load balancer.

Each step checks for an existing resource first, so the script can be rerun after a partial failure. Existing resources are not modified. If the origin already exists with a different host name or host header than the one requested, the script prints a warning and leaves it unchanged.

### Usage

```powershell
.\New-AFDSite.ps1 `
    -SubscriptionId 00000000-0000-0000-0000-000000000000 `
    -ResourceGroupName rg-edge `
    -ProfileName afd-prod `
    -EndpointName ep-web `
    -SecurityPolicyName sp-default `
    -PrimaryDomainName www.contoso.com `
    -CustomDomainName www.contoso.com, contoso.com `
    -OriginHostName app-contoso-web.azurewebsites.net
```

The primary domain is added to `-CustomDomainName` automatically if it is not already listed.

### Output

A table of DNS records to create for each domain: the `_dnsauth.<domain>` TXT record and token for domain validation, and the CNAME to the endpoint host name. Apex domains cannot use a CNAME; use an Azure DNS alias record or your DNS provider's equivalent.

### Parameters

| Parameter | Required | Description |
|---|---|---|
| `SubscriptionId` | Yes | Subscription containing the profile |
| `ResourceGroupName` | Yes | Resource group of the profile |
| `ProfileName` | Yes | Existing Front Door profile |
| `EndpointName` | Yes | Existing endpoint that receives the route |
| `SecurityPolicyName` | Yes | Existing security policy to associate the domains with |
| `PrimaryDomainName` | Yes | Domain used to name the origin group, origin, and route |
| `CustomDomainName` | Yes | All domains to add to the route and WAF policy |
| `OriginHostName` | No | Backend host name or IP that Front Door forwards to. Defaults to the primary domain with `-origin` inserted after the first label |
| `OriginHostHeader` | No | Host header (and TLS SNI) sent to the origin. Defaults to `OriginHostName` |
| `HealthProbeEnabled` | No | Enables the origin group health probe. Leave off for single-origin groups, where probes add origin load without improving failover |

## Test-AFDExposure.ps1

Read-only audit of one or more profiles. For each domain and origin it records how the name resolves in public DNS, and for each origin whether it accepts connections from the internet without going through Front Door.

### Requirements

- PowerShell 7 or later
- Az.Accounts (`Install-Module Az.Accounts`)
- ImportExcel (`Install-Module ImportExcel`), only when using `-OutputDirectory`
- Reader on the Front Door profile
- Outbound access from the machine running the script to the origins, and to `dns.google` (or `cloudflare-dns.com`) on 443 or to `8.8.8.8` (or `1.1.1.1`) on 53

### Usage

```powershell
# One profile, console output only
.\Test-AFDExposure.ps1 -ResourceGroupName rg-edge -ProfileName afd-prod

# Every Standard/Premium profile in a subscription, with a workbook per profile
.\Test-AFDExposure.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -OutputDirectory C:\Temp\AFD
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `SubscriptionId` | Current context | Subscription to query |
| `ResourceGroupName` | All | Limit to one resource group |
| `ProfileName` | All | Limit to one profile. Requires `ResourceGroupName` |
| `DnsResolver` | `Google` | `Google` or `Cloudflare` |
| `TimeoutMs` | `3000` | TCP connect timeout per IP and port. HTTP reads use twice this value |
| `SkipHttpProbe` | Off | Skip the HTTP request to origins and rely on TCP results only |
| `IncludeIPv6` | Off | Also test origin AAAA records |
| `OutputDirectory` | None | Write `AFD-<ProfileName>-<timestamp>.xlsx` per profile |

### How it works

1. Reads endpoints, custom domains, routes, origin groups, and origins through the ARM REST API (`2025-04-15`). Only Az.Accounts is needed, so results do not depend on the installed Az.Cdn version.
2. Resolves each domain and origin through DNS-over-HTTPS against Google or Cloudflare. This reflects public DNS and ignores hosts files, split-horizon DNS, and Private DNS zones. If DNS-over-HTTPS is blocked, it falls back to classic DNS against the same provider using `Resolve-DnsName` on Windows or `dig` elsewhere.
3. Determines which ports Front Door uses for each origin from the forwarding protocol of every route that references its origin group: HttpsOnly uses the origin HTTPS port, HttpOnly uses the HTTP port, and MatchRequest uses whichever protocols the route accepts.
4. Opens a TCP connection to each public origin IP on those ports.
5. Sends a GET request directly to the origin IP over a raw socket, with SNI and Host set to the origin host header as Front Door does. It records the status line, `Server` header, and certificate issuer. This distinguishes an origin that accepts connections but rejects non-Front Door requests (for example, 403 from App Service access restrictions) from one that serves content directly.

### Domain results (PointedAtAFD)

| Value | Meaning |
|---|---|
| Yes | CNAME chain includes the endpoint that the domain's route is bound to |
| Yes - other endpoint | CNAME chain includes a different `*.azurefd.net` endpoint. Check for a stale record or a domain bound to the wrong profile |
| Likely - apex/alias | No CNAME, but the A/AAAA records match the endpoint's IPs. Expected for apex domains that use an Azure DNS alias record |
| No | Resolves somewhere other than Front Door |
| No (NXDOMAIN) | Name does not exist in public DNS |

Custom domains that are not attached to any route are flagged in the Notes column.

### Origin results (Exposure)

| Category | Results | Meaning |
|---|---|---|
| Exposed | EXPOSED (origin served HTTP directly) | Origin returned 2xx or 3xx without going through Front Door. Front Door WAF and access controls can be bypassed |
| Reachable | Reachable (TCP open, HTTP 4xx or 5xx) | Port is open but the request was refused. Usually an origin that validates Front Door traffic. Confirm the 4xx comes from the origin and not a proxy |
| Not reachable | Not reachable, Not exposed (private IP only), Likely not reachable | Connection failed, or the origin resolves only to private addresses |
| Unknown / not tested | Not resolvable, Unknown, Not tested | The test could not reach a conclusion. See the Notes column |

### Networks with TLS inspection or proxies

Firewalls that decrypt TLS or proxy TCP can make closed origins look open, or turn origin responses into proxy responses. Before testing origins, the script runs three checks and records the results on the Summary sheet:

| Check | Test | Effect when triggered |
|---|---|---|
| Direct egress | TCP to `8.8.8.8:443` | Origin results are reported as Unknown instead of Not reachable |
| TLS inspection | Certificate presented for `dns.google` is not issued by Google Trust Services | Origin probes that return the same issuer are marked as inspected. 4xx results are annotated as possible proxy block pages, and 502/503/504 results as Likely not reachable |
| TCP spoofing | TCP to `192.0.2.1` (TEST-NET-1, never routed) on each tested port | TCP results on that port are ignored and the HTTP probe determines the result |

Results reflect the network the script runs from. If an origin allows the client's own egress IPs, it will appear reachable even when it is closed to the rest of the internet. Closed non-standard ports can also be the result of local egress filtering. For results that represent the internet as a whole, run the script from a host outside the corporate network, such as Azure Cloud Shell or a small VM with direct egress.

### Output

The console shows one block per path from domain to origin, with the result color-coded.

With `-OutputDirectory`, each profile is written to its own workbook:

| Sheet | Contents |
|---|---|
| Summary | Run details (subscription, time, host, DNS method, network checks), origin and path counts by exposure category, custom domain counts by PointedAtAFD, and a list of exposed origins with the domains that lead to them |
| Paths | One row per domain, route, and origin, with a one-line `Path` column. Domains without a route and origin groups no route uses get their own rows |
| Domains | One row per custom domain and endpoint host name |
| Origins | One row per origin with DNS, ports, HTTP probe, and exposure details |

Origin counts on the Summary sheet count each origin once. Path counts count every domain-to-origin path, so one exposed origin behind three domains is 1 origin and 3 paths.

The script also returns an object with `Paths`, `Domains`, and `Origins` properties for further processing in PowerShell.

## Restricting origins

An origin that reports Exposed or Reachable should accept traffic only from your Front Door profile. Common approaches:

| Origin type | Restriction |
|---|---|
| App Service, Functions | Access restriction rule for the `AzureFrontDoor.Backend` service tag with an `X-Azure-FDID` header filter set to the profile ID |
| VM, Application Gateway, load balancer | NSG rule allowing the `AzureFrontDoor.Backend` service tag on the origin ports, plus an `X-Azure-FDID` check in the application or WAF |
| Storage, App Service, internal load balancer (Premium only) | Private Link origin, with public network access disabled on the origin resource |

The service tag covers every Front Door customer, so it must be combined with the `X-Azure-FDID` header check. Without the header check, another tenant's Front Door profile can reach the origin. The profile ID is the `frontDoorId` property of the profile.
