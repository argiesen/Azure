# Azure

PowerShell scripts, Azure CLI snippets, ARM templates, and Azure Policy definitions for assessing, deploying, and operating Azure environments.

## Requirements

Unless a script or folder README says otherwise:

- PowerShell 7 or later
- Az PowerShell module (`Install-Module Az`)
- An authenticated session (`Connect-AzAccount`) with at least Reader on the subscriptions in scope

Most assessment scripts iterate over every subscription the signed-in account can see. Scripts that change resources are marked in the tables below. Review them and test in a non-production subscription before running them broadly.

## Repository layout

| Folder | Contents |
|---|---|
| [EnvironmentReview/Network](EnvironmentReview/Network) | Read-only network inventory exports for environment assessments |
| [Services](Services) | Scripts grouped by Azure or Entra service |
| [Policies](Policies) | Azure Policy definitions, initiative, and assignment for resource tagging |
| [Roles](Roles) | Custom RBAC role definitions |
| [ARMTemplates](ARMTemplates) | ARM templates |
| [Tools](Tools) | Setup for third-party tools |
| Repository root | Subscription-wide operational scripts and command notes |

## Environment review

Read-only scripts that export network configuration across all subscriptions. Output is written to the current directory.

| Script | Output | Description |
|---|---|---|
| [Get-AzNSGsToCSV.ps1](EnvironmentReview/Network/Get-AzNSGsToCSV.ps1) | CSV | NSG rules, one row per rule |
| [Get-AzNSGsToJSON.ps1](EnvironmentReview/Network/Get-AzNSGsToJSON.ps1) | JSON | NSGs and rules grouped by subscription |
| [Get-AzPublicIPsToCSV.ps1](EnvironmentReview/Network/Get-AzPublicIPsToCSV.ps1) | CSV | Public IP addresses and the resources they are associated with |
| [Get-AzPublicIPsToJSON.ps1](EnvironmentReview/Network/Get-AzPublicIPsToJSON.ps1) | JSON | Public IP addresses grouped by subscription |
| [Get-AzPublicIPsFromJSONtoCSV.ps1](EnvironmentReview/Network/Get-AzPublicIPsFromJSONtoCSV.ps1) | CSV | Converts the output of `Get-AzPublicIPsToJSON.ps1` (`AllAzurePublicIPDetails.json`) to CSV |
| [Get-AzStoragePublicContainers.ps1](EnvironmentReview/Network/Get-AzStoragePublicContainers.ps1) | CSV | Blob containers that allow anonymous access on storage accounts with public network access enabled |
| [Get-AzVirtualNetworksToJSON.ps1](EnvironmentReview/Network/Get-AzVirtualNetworksToJSON.ps1) | JSON | Virtual networks and subnets |
| [Get-AzVirtualNetworkSubnetsToCSV.ps1](EnvironmentReview/Network/Get-AzVirtualNetworkSubnetsToCSV.ps1) | CSV | Subnets, one row per subnet |
| [Get-AzVirtualNetworkPeeringsToJSON.ps1](EnvironmentReview/Network/Get-AzVirtualNetworkPeeringsToJSON.ps1) | JSON | Virtual network peerings and their state |
| [Get-AzVirtualNetworkOutboundAccess.ps1](EnvironmentReview/Network/Get-AzVirtualNetworkOutboundAccess.ps1) | JSON | Subnet NAT gateway and default outbound access settings |
| [Get-AzVirtualNetworkTopologyToJSON.ps1](EnvironmentReview/Network/Get-AzVirtualNetworkTopologyToJSON.ps1) | JSON | Virtual networks and Virtual WAN hubs, with optional files per subscription and per region |

## Services

| Folder | Description |
|---|---|
| [Services/FrontDoor](Services/FrontDoor) | Onboard sites to Front Door Standard/Premium and audit domain and origin exposure. See the [Front Door README](Services/FrontDoor/README.md) |
| [Services/ADSync](Services/ADSync) | Match cloud-only Entra ID users and groups to on-premises Active Directory before enabling Entra Connect sync |
| [Services/FileSync](Services/FileSync) | Deploy Azure File Sync and register a server |
| [Services/Storage](Services/Storage) | Storage account deployment and Azure Files AD DS authentication notes |

### ADSync

These scripts prepare a tenant with cloud-only accounts for directory synchronization. They export Entra ID users and groups, match them to on-premises AD objects (creating or updating AD objects where needed), and set the Entra ID `ImmutableId` so Entra Connect hard-matches instead of creating duplicates.

| Script | Changes resources | Description |
|---|---|---|
| [Invoke-HybridID.ps1](Services/ADSync/Invoke-HybridID.ps1) | Yes | Four-step workflow: export Entra ID objects, match to AD, update AD, update Entra ID. Run each step with `-Step1` through `-Step4` |
| [Invoke-AzureADMatch.ps1](Services/ADSync/Invoke-AzureADMatch.ps1) | Yes | Earlier version of the matching workflow |
| [Invoke-AzureADCreate.ps1](Services/ADSync/Invoke-AzureADCreate.ps1) | Yes | Creates or updates AD objects from the exported CSVs |
| [AzureADSyncUsers.ps1](Services/ADSync/AzureADSyncUsers.ps1), [AzureADSyncGroups.ps1](Services/ADSync/AzureADSyncGroups.ps1) | Yes | Step-by-step versions of the user and group process |

The CSV files in the folder are samples from a Microsoft demo tenant showing the export format.

These scripts use the AzureAD PowerShell module, which Microsoft has retired. They need to be ported to Microsoft Graph PowerShell before use in current tenants.

## Root scripts

| Script | Changes resources | Description |
|---|---|---|
| [Get-AzLinkedInventory.ps1](Get-AzLinkedInventory.ps1) | No | Inventory of all resources with their parent or linked resource, across all subscriptions |
| [Disable-ManagedDiskExternalAccess.ps1](Disable-ManagedDiskExternalAccess.ps1) | Yes | Sets the network access policy on managed disks to `DenyAll`, blocking SAS export and import. Prompts for an optional subscription and resource group filter |
| [Remove-DiagnosticsSettings.ps1](Remove-DiagnosticsSettings.ps1) | Yes | Removes diagnostic settings that send to a specific Log Analytics workspace. Runs in dry-run mode by default; set the workspace ID and tenant ID before use |
| [Update-VMHostnameTag.ps1](Update-VMHostnameTag.ps1) | Yes | Azure Automation runbook that tags each VM with its guest OS hostname, using Run Command and a system-assigned managed identity |

Command notes, with placeholders in angle brackets to replace before use:

| File | Description |
|---|---|
| [Azure Keyvault.txt](Azure%20Keyvault.txt) | Create a key vault, store a VM local admin password, and reference it from an ARM template parameter file |
| [Azure VPN Config.txt](Azure%20VPN%20Config.txt) | Deploy a VPN gateway and a site-to-site connection to an on-premises network |

## Policies

Custom Azure Policy definitions for tag governance. Each definition takes its effect as a parameter, so it can be assigned in audit mode first.

| Definition | Description |
|---|---|
| Audit-Tags-AllResourceTypes | Require a tag on resources |
| Audit-Tags-AllResourceTypesAllowedValues | Require a tag on resources with allowed values |
| Audit-Tags-AllResourceTypesLikeMatch | Require a tag on resources with a like-matched value |
| Audit-Tags-AllResourceTypesPatternMatch | Require a tag on resources with a pattern-matched value |
| Audit-Tags-ResourceGroupsAllowedValues | Require a tag on resource groups with allowed values |
| Audit-Tags-SpecifiedResourceTypes | Require a tag on specified resource types |
| Audit-Tags-SpecifiedResourceTypesAllowedValues | Require a tag on specified resource types with allowed values |
| Audit-Tags-SpecifiedResourceTypesDependentTagValue | Require a tag on specified resource types when another tag has a specific value |

[Initiatives/Enforce-Tags.json](Policies/Initiatives/Enforce-Tags.json) groups the definitions into a Required Tags initiative, and [Assignments/Enforce-Tags.json](Policies/Assignments/Enforce-Tags.json) assigns it.

To deploy, use [Deploy-PolicyJSON.ps1](Policies/Deploy-PolicyJSON.ps1), which classifies each JSON file as a definition or initiative and deploys it to a management group, or [create-policy-set-definition.azcli](Policies/create-policy-set-definition.azcli) for the Azure CLI. Set the management group name and source folder in the script before running it.

## Roles

| Role | Description |
|---|---|
| [RunVMCommand.json](Roles/RunVMCommand.json) | Least-privilege custom role for running VM Run Commands. Used by `Update-VMHostnameTag.ps1` in place of Virtual Machine Contributor |

## ARM templates

| Template | Description |
|---|---|
| [vnet-snet-custom-dns](ARMTemplates/vnet-snet-custom-dns/vnet-snet-custom-dns.json) | Virtual network with one subnet and custom DNS servers |

## Tools

| Tool | Description |
|---|---|
| [Prowler](Tools/Prowler/create-sp.azcli) | Creates the service principal, Microsoft Graph permissions, and role assignments Prowler needs to scan a tenant |
