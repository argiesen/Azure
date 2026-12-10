$TenantId = "<tenant-id>"
$sentinel_laws_id = "/subscriptions/<subscription-id>/resourcegroups/<resource-group>/providers/microsoft.operationalinsights/workspaces/<workspace-name>"
$DryRun = $true

if($DryRun) {
  Write-Warning "DRY RUN ENABLED."
} else {
  Write-Warning "DRY RUN NOT ENABLED!"
}

Get-AzSubscription -TenantId $TenantId | ForEach-Object {
  Set-AzContext $_.id | Out-Null
  Write-Output "Subscription: $($_.Name)"
  
  # Storage Accounts
  $StorageAccountSubResources = @(
    "" # For the storage account itself (without subresource IDs appended)
    "/blobServices/default"
    "/fileServices/default"
    "/queueServices/default"
    "/tableServices/default"
  )
  Get-AzStorageAccount | `
  ForEach-Object {
    ForEach($SubResource in $StorageAccountSubResources) {
      Get-AzDiagnosticSetting -ResourceId ($_.id + $SubResource) | `
      Where-Object WorkspaceId -eq $sentinel_laws_id | `
      Select-Object Name,@{n="ResourceUri";e={$_.Id -replace "(?=/providers/microsoft.insights).*"}} | `
      ForEach-Object {
        if($DryRun) {
          Write-Output "DRY RUN: Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
        } else {
          Write-Output "Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
          Remove-AzDiagnosticSetting -Name $_.Name -ResourceId $_.ResourceUri
        }
      }
    }
  }
  
  # Network Security Groups
  Get-AzNetworkSecurityGroup | `
  ForEach-Object {
    Get-AzDiagnosticSetting -resourceId $_.id | `
    Where-Object WorkspaceId -eq $sentinel_laws_id | `
    Select-Object Name,@{n="ResourceUri";e={$_.Id -replace "(?=/providers/microsoft.insights).*"}} | `
    ForEach-Object {
      if($DryRun) {
        Write-Output "DRY RUN: Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
      } else {
        Write-Output "Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
        Remove-AzDiagnosticSetting -Name $_.Name -ResourceId $_.ResourceUri
      }
  }
  }

  # Azure Key Vaults
  Get-AzKeyVault | `
  ForEach-Object {
    Get-AzDiagnosticSetting -resourceId $_.ResourceId | `
    Where-Object WorkspaceId -eq $sentinel_laws_id | `
    Select-Object Name,@{n="ResourceUri";e={$_.Id -replace "(?=/providers/microsoft.insights).*"}} | `
    ForEach-Object {
      if($DryRun) {
        Write-Output "DRY RUN: Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
      } else {
        Write-Output "Removing Diagnostic Setting '$($_.Name)' from '$($_.ResourceUri)'"
        Remove-AzDiagnosticSetting -Name $_.Name -ResourceId $_.ResourceUri
      }
    }
  }
}