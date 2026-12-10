<#
  .SYNOPSIS
    Prepares cloud-only Microsoft Entra ID users and groups for Microsoft Entra Connect sync. Matches or creates each
    object in on-premises Active Directory and sets the Entra ID onPremisesImmutableId so users hard match instead of
    being duplicated.

  .DESCRIPTION
    Run the steps in order. Every step reads and writes the same CSV files, so steps can run on different machines:
    steps 1 and 4 on an admin workstation, steps 2 and 3 on a domain-joined server with the ActiveDirectory module.

      Step 1 (-ExportAzureAD): Exports enabled, cloud-only member users and non-Microsoft 365 groups from Entra ID
              through Microsoft Graph. Users with a shared mailbox are flagged through Exchange Online.
      Step 2 (-MatchActiveDirectory): Matches each user to AD by UPN, then mail, then display name, and each group by
              mail, then display name. Calculates ImmutableId from the AD objectGUID.
      Step 3 (-UpdateActiveDirectory): Creates unmatched users and groups in AD (default) and, with
              -UpdateADObjects $true, updates mail, proxy addresses and group membership on matched objects.
      Step 4 (-UpdateAzureAD): Writes ImmutableId to each matched or created Entra ID user.

    Review the CSV files between steps. Only users are hard matched. Entra Connect soft matches mail-enabled groups by
    SMTP proxy address. Non-mail-enabled security groups cannot be matched; the AD copy syncs as a separate group.

    Step 3 writes the password of each user it creates to the log file. Protect or delete the log after use.

  .NOTES
    Name: Invoke-HybridID.ps1
    Author: Andy Giesen

    Required modules:
      Steps 1 and 4: Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups
      Step 1 (users): ExchangeOnlineManagement 3.x
      Steps 2 and 3: ActiveDirectory (RSAT)

    Required permissions:
      Step 1: Graph User.Read.All and Group.Read.All; Exchange Online View-Only Recipients or higher
      Steps 2 and 3: rights to read, create and modify users and groups in AD
      Step 4: Graph User.ReadWrite.All, with the signed-in admin holding User Administrator or higher

  .PARAMETER ExportAzureAD
    Step 1. Alias: Step1, ExportEntraId.

  .PARAMETER MatchActiveDirectory
    Step 2. Alias: Step2.

  .PARAMETER UpdateActiveDirectory
    Step 3. Alias: Step3.

  .PARAMETER UpdateAzureAD
    Step 4. Alias: Step4, UpdateEntraId.

  .PARAMETER TenantId
    Tenant to connect to in steps 1 and 4. Defaults to the account's home tenant.

  .PARAMETER UserUPNFilter
    Regular expression. Users whose UPN matches are excluded from the export.

  .PARAMETER UserPassword
    Initial password for users created in step 3. If omitted, a random 16-character password is generated per user.

  .EXAMPLE
    .\Invoke-HybridID.ps1 -Step1 -UserUPNFilter '^(admin|svc-)'

  .EXAMPLE
    .\Invoke-HybridID.ps1 -Step2
    .\Invoke-HybridID.ps1 -Step3
    .\Invoke-HybridID.ps1 -Step4
#>

[cmdletbinding()]
param (
	[Alias("Step1", "ExportEntraId")]
	[switch]$ExportAzureAD,
	[Alias("Step2")]
	[switch]$MatchActiveDirectory,
	[Alias("Step3")]
	[switch]$UpdateActiveDirectory,
	[Alias("Step4", "UpdateEntraId")]
	[switch]$UpdateAzureAD,
	[string]$UserCSV = "AzureADUsers.csv",
	[string]$GroupCSV = "AzureADGroups.csv",
	[string]$TenantId,
	[string]$UserUPNFilter,
	[string]$UserPassword,
	[bool]$CreateADObjects = $true,
	[bool]$UpdateADObjects = $false,
	[bool]$IncludeUsers = $true,
	[bool]$IncludeGroups = $true
)

function Write-Log {
	param(
		[string]$Message,
		[ValidateSet("File", "Screen", "FileAndScreen")]
		[string]$OutTo = "FileAndScreen",
		[ValidateSet("Info", "Warn", "Error", "Verb", "Debug")]
		[string]$Level = "Info",
		[ValidateSet("Black", "DarkMagenta", "DarkRed", "DarkBlue", "DarkGreen", "DarkCyan", "DarkYellow", "Red", "Blue", "Green", "Cyan", "Magenta", "Yellow", "DarkGray", "Gray", "White")]
		[String]$ForegroundColor = "White",
		[ValidateRange(1,30)]
		[int]$Indent = 0,
		[switch]$Clobber,
		[switch]$NoNewLine
	)

	if (!($LogPath)){
		$LogPath = "$($env:ComputerName)-$(Get-Date -f yyyyMMdd).log"
	}

	$msg = "{0} : {1,-5} : {2}{3}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level.ToUpper(), ("  " * $Indent), $Message
	if ($OutTo -match "File"){
		if (($Level -ne "Verb") -or ($VerbosePreference -eq "Continue")){
			if ($Clobber){
				$msg | Out-File $LogPath -Force
			}else{
				$msg | Out-File $LogPath -Append
			}
		}
	}

	$msg = "{0}{1}" -f ("  " * $Indent), $Message
	if ($OutTo -match "Screen"){
		switch ($Level){
			"Info" {
				if ($NoNewLine){
					Write-Host $msg -ForegroundColor $ForegroundColor -NoNewLine
				}else{
					Write-Host $msg -ForegroundColor $ForegroundColor
				}
			}
			"Warn" {Write-Warning $msg}
			"Error" {$host.ui.WriteErrorLine($msg)}
			"Verb" {Write-Verbose $msg}
			"Debug" {Write-Debug $msg}
		}
	}
}

#$LogPath = "AzureADMatch.log"
$LogPath = "HybridID.log"
#$LogOutTo = "FileAndScreen"
$Indent = 0

function Test-RequiredModule {
	param ([string[]]$Name)

	foreach ($module in $Name){
		if (-not (Get-Module -ListAvailable -Name $module)){
			Write-Log "Module $module is not installed. Run: Install-Module $module -Scope CurrentUser" -Level "Error"
			return $false
		}
		Import-Module $module -ErrorAction SilentlyContinue | Out-Null
	}
	return $true
}

function Connect-GraphSession {
	#Reuses an existing session when it already holds the scopes (a ReadWrite scope satisfies the matching Read scope)
	param ([string[]]$Scopes)

	$context = Get-MgContext
	if ($context){
		if ($context.AuthType -eq "AppOnly"){
			return $true
		}
		$missing = @($Scopes | Where-Object { $context.Scopes -notcontains $_ -and $context.Scopes -notcontains ($_ -replace '\.Read\.', '.ReadWrite.') })
		if (-not $missing){
			return $true
		}
	}

	Write-Log "Connecting to Microsoft Graph..."
	$connectParams = @{ Scopes = $Scopes; NoWelcome = $true; ErrorAction = "Stop" }
	if ($TenantId){
		$connectParams.TenantId = $TenantId
	}
	try{
		Connect-MgGraph @connectParams
		return $true
	}catch{
		Write-Log "Unable to connect to Microsoft Graph: $($_.Exception.Message)" -Level "Error"
		return $false
	}
}

function New-RandomPassword {
	#Cryptographically random password containing upper, lower, digit and symbol characters
	param ([int]$Length = 16)

	$chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+'
	$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
	$bytes = New-Object byte[] $Length
	do {
		$rng.GetBytes($bytes)
		$password = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
	} until ($password -cmatch '[A-Z]' -and $password -cmatch '[a-z]' -and $password -match '[0-9]' -and $password -match '[^A-Za-z0-9]')
	$rng.Dispose()
	return $password
}

#COLLECT CLOUD OBJECTS FROM ENTRA ID
if ($ExportAzureAD){
	#https://learn.microsoft.com/microsoft-365/community/all-about-groups

	if (-not (Test-RequiredModule "Microsoft.Graph.Authentication", "Microsoft.Graph.Users", "Microsoft.Graph.Groups")){
		return
	}
	if (-not (Connect-GraphSession -Scopes "User.Read.All", "Group.Read.All")){
		return
	}

	if ($IncludeUsers){
		#Exchange Online is used only to flag users that have a shared mailbox
		if (-not (Test-RequiredModule "ExchangeOnlineManagement")){
			return
		}
		if (-not (Get-ConnectionInformation -ErrorAction SilentlyContinue | Where-Object State -eq "Connected")){
			Write-Log "Connecting to Exchange Online..."
			try{
				Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
			}catch{
				Write-Log "Unable to connect to Exchange Online: $($_.Exception.Message)" -Level "Error"
				return
			}
		}

		$sharedMailboxIds = @{}
		Get-EXOMailbox -RecipientTypeDetails SharedMailbox -ResultSize Unlimited -Properties ExternalDirectoryObjectId -ErrorAction Stop | ForEach-Object {
			$sharedMailboxIds[$_.ExternalDirectoryObjectId] = $true
		}

		#Enabled, cloud-only (never synced), member users
		$userProperties = "Id", "DisplayName", "UserPrincipalName", "Mail", "ProxyAddresses", "GivenName", "Surname", "JobTitle", "Department", "CompanyName",
			"StreetAddress", "City", "State", "Country", "PostalCode", "BusinessPhones", "MobilePhone", "OnPremisesImmutableId", "OnPremisesSyncEnabled",
			"AccountEnabled", "UsageLocation", "UserType"
		$mgUsers = Get-MgUser -All -Property $userProperties -ErrorAction Stop | Where-Object {
			$null -eq $_.OnPremisesSyncEnabled -and $_.AccountEnabled -eq $true -and $_.UserType -ne "Guest" -and $_.UserPrincipalName -notmatch "#EXT#"
		}
		if ($UserUPNFilter){
			$mgUsers = $mgUsers | Where-Object { $_.UserPrincipalName -notmatch $UserUPNFilter }
		}

		#Column order must match the CSV layout the later steps expect
		$aadUsers = foreach ($user in $mgUsers){
			[PSCustomObject][ordered]@{
				DisplayName       = $user.DisplayName
				SamAccountName    = $null
				UserPrincipalName = $user.UserPrincipalName
				Mail              = $user.Mail
				AdMail            = $null
				ProxyAddresses    = ($user.ProxyAddresses -match '^SMTP:|^SIP:') -join ';'
				AdProxyAddresses  = $null
				Description       = $null
				GivenName         = $user.GivenName
				Surname           = $user.Surname
				JobTitle          = $user.JobTitle
				Department        = $user.Department
				CompanyName       = $user.CompanyName
				StreetAddress     = $user.StreetAddress
				City              = $user.City
				State             = $user.State
				Country           = $user.Country
				PostalCode        = $user.PostalCode
				TelephoneNumber   = @($user.BusinessPhones)[0]
				Mobile            = $user.MobilePhone
				ImmutableId       = $user.OnPremisesImmutableId
				AzObjectId        = $user.Id
				AdObjectGuid      = $null
				AdDN              = $null
				AdOU              = $null
				ObjectType        = $(if ($sharedMailboxIds.ContainsKey($user.Id)){ "SharedMailbox" })
				Match             = $null
				Status            = $null
				UsageLocation     = $user.UsageLocation
				Notes             = $null
			}
		}

		Write-Log "Exporting $(@($aadUsers).Count) Entra ID users to $UserCSV" -OutTo Screen
		$aadUsers | Sort-Object DisplayName | Export-Csv -NoTypeInformation $UserCSV
	}

	if ($IncludeGroups){
		#Cloud-only groups, excluding Microsoft 365 groups, which are not created in AD
		$groupProperties = "Id", "DisplayName", "Mail", "MailEnabled", "MailNickname", "ProxyAddresses", "Description", "SecurityEnabled",
			"OnPremisesSyncEnabled", "OnPremisesSecurityIdentifier", "GroupTypes"
		$mgGroups = Get-MgGroup -All -Property $groupProperties -ErrorAction Stop | Where-Object {
			$null -eq $_.OnPremisesSyncEnabled -and $_.GroupTypes -notcontains "Unified"
		}

		$aadGroups = foreach ($group in $mgGroups){
			$notes = @()

			#Only user members can be recreated in AD by UPN
			$members = @(Get-MgGroupMember -GroupId $group.Id -All -ErrorAction Stop)
			$userMembers = @($members | Where-Object { $_.AdditionalProperties["@odata.type"] -eq "#microsoft.graph.user" } |
				ForEach-Object { $_.AdditionalProperties["userPrincipalName"] })
			if ($members.Count -gt $userMembers.Count){
				$notes += "$($members.Count - $userMembers.Count) non-user members (groups, devices, contacts) not exported"
			}
			if ($group.GroupTypes -contains "DynamicMembership"){
				$notes += "Dynamic membership in Entra ID; the AD group gets a static copy of current members"
			}

			$mailNickName = $group.MailNickname
			if ($group.SecurityEnabled -eq $true -and $group.MailEnabled -eq $true){
				$objectType = "GroupMailSecurity"
			}elseif ($group.SecurityEnabled -eq $true){
				$objectType = "GroupSecurity"
				$mailNickName = $null
				$notes += "Non mail-enabled security groups do not support soft or hard matching"
			}elseif ($group.MailEnabled -eq $true){
				$objectType = "GroupDistribution"
			}else{
				$objectType = $null
			}

			#Column order must match the CSV layout the later steps expect
			[PSCustomObject][ordered]@{
				DisplayName                  = $group.DisplayName
				SamAccountName               = $null
				MailEnabled                  = $group.MailEnabled
				Mail                         = $group.Mail
				AdMail                       = $null
				MailNickName                 = $mailNickName
				ProxyAddresses               = ($group.ProxyAddresses -match '^SMTP:') -join ';'
				AdProxyAddresses             = $null
				Members                      = $userMembers -join ';'
				Description                  = $group.Description
				SecurityEnabled              = $group.SecurityEnabled
				ImmutableId                  = $null
				OnPremisesSecurityIdentifier = $group.OnPremisesSecurityIdentifier
				AzObjectId                   = $group.Id
				AdObjectGuid                 = $null
				AdDN                         = $null
				AdOU                         = $null
				ObjectType                   = $objectType
				Match                        = $null
				Status                       = $null
				Notes                        = $notes -join '; '
			}
		}

		Write-Log "Exporting $(@($aadGroups).Count) Entra ID groups to $GroupCSV" -OutTo Screen
		$aadGroups | Sort-Object DisplayName | Export-Csv -NoTypeInformation $GroupCSV
	}
}

#UPDATE OBJECT LISTS WITH ON PREMISE INFORMATION: SAMACCOUNTNAME, OBJECTID, IMMUTABLEID
if ($MatchActiveDirectory){
	#Require ActiveDirectory module
	Import-Module ActiveDirectory -ErrorAction SilentlyContinue | Out-Null
	if (!$?){
		Write-Log "Unable to import ActiveDirectory PS module. Quitting." -Level "Error"
		return
	}

	if ($IncludeUsers){
		#$LogPath = "AzureADMatchUsers.log"
		Write-Log
		Write-Log "Matching users"
		Write-Log

		$aadUsers = Import-Csv $UserCSV

		#Iterate through users to get ObjectGUID and convert to Base64 string for ImmutableId and update aadUsers variable
		$upnSuffixes = Get-AdForest | Select-Object UPNSuffixes -ExpandProperty UPNSuffixes
		$upnSuffixes += (Get-AdForest).Name
		foreach ($user in $aadUsers){
			$userOut = $null

			#Match based on UserPrincipalName attribute
			$upnDomain = $($user.UserPrincipalName -split "@")[1]
			$upn = $user.UserPrincipalName
			if (($upnSuffixes -contains $upnDomain) -and ($userOut = Get-ADUser -Filter 'UserPrincipalName -eq $upn' -Properties Mail,ProxyAddresses)){
				if ($userOut.Mail -eq $user.Mail){
					Write-Log "UPN+MAIL: $($user.UserPrincipalName)"
					$user.Match = "UPN+MAIL"
				}else{
					Write-Log "UPN: $($user.UserPrincipalName)"
					$user.Match = "UPN"
				}
			}

			#Match based on Mail attribute
			$mail = $user.Mail
			if ($null -eq $userOut){
				if ($user.Mail -ne "" -and ($userOut = Get-ADUser -Filter 'Mail -eq $mail' -Properties Mail,ProxyAddresses)){
					Write-Log "MAIL: $($user.Mail)"
					$user.Match = "MAIL"
				}
			}

			#Last restort match based on DisplayName attribute
			$displayName = $user.DisplayName
			if ($null -eq $userOut){
				if (($userOut = Get-ADUser -Filter 'Name -eq $displayName' -Properties Mail,ProxyAddresses)){
					Write-Log "DISPLAYNAME: $($user.DisplayName)"
					$user.Match = "DISPLAYNAME"
				}
			}

			#Update user properties and calculate ImmutableId
			if ($userOut){
				$user.SamAccountName = $userOut.SamAccountName
				$user.Status = "Matched"
				$user.AdMail = $userOut.Mail
				$user.AdProxyAddresses = ($userOut.ProxyAddresses -match '^SMTP:|^SIP:') -join ';'
				$user.AdObjectGUID = $userOut.ObjectGUID
				$user.AdDN = $userOut.DistinguishedName
				$user.AdOU = ($userOut.DistinguishedName -split "^(.+?),")[2]
				if ($null -ne $user.AdObjectGUID -and $user.ImmutableId -eq ""){
					$user.ImmutableId = [System.Convert]::ToBase64String($($userOut.ObjectGUID).ToByteArray())
				}
			}else{
				Write-Log "NOMATCH: $($user.UserPrincipalName)" -Level Warn
				$user.Status = "NotMatched"
			}
		}

		#Assumes you might be switching machines between doing on premise and Azure AD
		$aadUsers | Export-Csv -NoTypeInformation $UserCSV

		Write-Log #Create gap in logs
	}

	if ($IncludeGroups){
		#$LogPath = "AzureADMatchGroups.log"
		Write-Log
		Write-Log "Matching groups"
		Write-Log

		$aadGroups = Import-Csv $GroupCSV

		#Iterate through groups to get ObjectGUID and convert to Base64 string for ImmutableId and update aadGroups variable
		$upnSuffixes = Get-AdForest | Select-Object UPNSuffixes -ExpandProperty UPNSuffixes
		$upnSuffixes += (Get-AdForest).Name
		foreach ($group in $aadGroups){
			$groupOut = $null

			#Match based on Mail attribute
			$mail = $group.Mail
			if ($group.Mail -ne "" -and ($groupOut = Get-ADGroup -Filter 'Mail -eq $mail' -Properties Mail,ProxyAddresses)){
				Write-Log "MAIL: $($group.Mail)"
				$group.Match = "MAIL"
			}

			#Last restort match based on DisplayName attribute
			$displayName = $group.DisplayName
			if ($null -eq $groupOut -and ($groupOut = Get-ADGroup -Filter 'Name -eq $displayName' -Properties Mail,ProxyAddresses)){
				Write-Log "DISPLAYNAME: $($group.DisplayName)"
				$group.Match = "DISPLAYNAME"
			}

			#Update group properties and calculate ImmutableId
			if ($groupOut){
				$group.SamAccountName = $groupOut.SamAccountName
				$group.Status = "Matched"
				$group.AdMail = $groupOut.Mail
				$group.AdProxyAddresses = ($groupOut.ProxyAddresses -match '^SMTP:') -join ';'
				$group.AdObjectGUID = $groupOut.ObjectGUID
				$group.AdDN = $groupOut.DistinguishedName
				$group.AdOU = ($groupOut.DistinguishedName -split "^(.+?),")[2]
				if ($null -ne $group.AdObjectGUID -and $group.ImmutableId -eq ""){
					$group.ImmutableId = [System.Convert]::ToBase64String($($groupOut.ObjectGUID).ToByteArray())
				}
			}else{
				Write-Log "NOMATCH: $($group.DisplayName)" -Level Warn
				$group.Status = "NotMatched"
			}
		}

		#Assumes you might be switching machines between doing on premise and Azure AD
		$aadGroups | Export-Csv -NoTypeInformation $GroupCSV

		Write-Log #Create gap in logs
	}
}

if ($UpdateActiveDirectory){
	if ($CreateADObjects){
		#$LogPath = "AzureADCreate.log"

		if ($IncludeUsers){
			Write-Log
			Write-Log "Creating users"
			Write-Log

			$aadUsers = Import-Csv $UserCSV

			#Process users that did not match and therefor do not have a discovered DN
			foreach ($user in ($aadUsers | Where-Object {$_.AdDN -eq ""})){
				#Use defined password or randomly generate and convert to secure string
				if ($UserPassword){
					$userPasswordString = $UserPassword
				}else{
					$userPasswordString = New-RandomPassword
				}
				$userPasswordSecure = ConvertTo-SecureString $userPasswordString -AsPlainText -Force

				#Derive SamAccountName from UPN if no custom SamAccountName
				if ($user.SamAccountName -eq ""){
					$user.SamAccountName = ($user.UserPrincipalName -split '@')[0]
				}

				#Create user; try/catch for error handling
				try {
					New-ADUser -Name $user.DisplayName -DisplayName $user.DisplayName -SamAccountName $user.SamAccountName -UserPrincipalName $user.UserPrincipalName -EmailAddress $user.Mail -Organization $user.OU -Enabled $true `
					-AccountPassword $userPasswordSecure -ErrorAction SilentlyContinue
				}catch{
					#Continue
				}

				#If creation is successful, set additional user properties
				if ($?){
					Write-Log "Created user: $($user.UserPrincipalName) / $userPasswordString"
					$user.Status = "Created"

					$upn = $user.UserPrincipalName
					$userOut = Get-ADUser -Filter 'UserPrincipalName -eq $upn' -ErrorAction SilentlyContinue
					$user.AdObjectGUID = $userOut.ObjectGUID
					$user.AdDN = $userOut.DistinguishedName
					$user.AdOU = ($userOut.DistinguishedName -split "^(.+?),")[2]
					$user.ImmutableId = [System.Convert]::ToBase64String($($userOut.ObjectGUID).ToByteArray())

					#Set ProxyAddresses
					$proxyList = [string[]]@($user.ProxyAddresses -split ';' | Where-Object {$_})
					if ($proxyList){
						Set-ADUser -Identity $user.AdDN -Replace @{ProxyAddresses=$proxyList} -ErrorAction SilentlyContinue
					}

					if ($?){
						Write-Log "Set ProxyAddresses: $($user.ProxyAddresses)" -Indent 1
					}else{
						Write-Log "Failed setting ProxyAddresses: $($user.ProxyAddresses): $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}

					#Set email address
					Set-ADUser -Identity $user.AdDN -EmailAddress $user.Mail -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Set EmailAddress: $($user.Mail)" -Indent 1
					}else{
						Write-Log "Failed setting EmailAddress: $($user.Mail): $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}

					#Set name
					if ($user.GivenName -eq ""){$user.GivenName = $null}
					if ($user.Surname -eq ""){$user.Surname = $null}
					Set-ADUser -Identity $user.AdDN -GivenName $user.GivenName -Surname $user.Surname -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Set GivenName ($($user.GivenName)), Surname ($($user.Surname))" -Indent 1
					}else{
						Write-Log "Failed setting GivenName ($($user.GivenName)), Surname ($($user.Surname)): $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}

					#Set title, department, company
					if ($user.JobTitle -eq ""){$user.JobTitle = $null}
					if ($user.Department -eq ""){$user.Department = $null}
					if ($user.CompanyName -eq ""){$user.CompanyName = $null}
					Set-ADUser -Identity $user.AdDN -Title $user.JobTitle -Department $user.Department -Company $user.CompanyName -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Set Title, Department, Company" -Indent 1
					}else{
						Write-Log "Failed setting Title, Department, Company: $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}

					#Set address
					if ($user.StreetAddress -eq ""){$user.StreetAddress = $null}
					if ($user.City -eq ""){$user.City = $null}
					if ($user.State -eq ""){$user.State = $null}
					if ($user.Country -eq "" -or ($user.Country).Length -gt 2){$user.Country = $null}
					if ($user.PostalCode -eq ""){$user.PostalCode = $null}
					Set-ADUser -Identity $user.AdDN -StreetAddress $user.StreetAddress -City $user.City -State $user.State -Country $user.Country -PostalCode $user.PostalCode -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Set StreetAddress, City, State, Country, PostalCode" -Indent 1
					}else{
						Write-Log "Failed setting StreetAddress, City, State, Country, PostalCode: $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}

					#Set phone numbers
					if ($user.TelephoneNumber -eq ""){$user.TelephoneNumber = $null}
					if ($user.Mobile -eq ""){$user.Mobile = $null}
					Set-ADUser -Identity $user.AdDN -OfficePhone $user.TelephoneNumber -MobilePhone $user.Mobile -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Set OfficePhone, MobilePhone" -Indent 1
					}else{
						Write-Log "Failed setting OfficePhone, MobilePhone: $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}
				}else{
					Write-Log "Failed creating user: $($user.UserPrincipalName): $($Error[0].Exception.Message)" -Level Error
				}
			}

			$aadUsers | Export-Csv -NoTypeInformation $UserCSV
		}

		if ($IncludeGroups){
			Write-Log
			Write-Log "Creating groups"
			Write-Log

			$aadGroups = Import-Csv $GroupCSV

			#Process groups that did not match and therefor do not have a discovered DN
			foreach ($group in ($aadGroups | Where-Object {$_.AdDN -eq ""})){
				#Derive SamAccountName from UPN if no custom SamAccountName
				if ($group.SamAccountName -eq ""){
					$group.SamAccountName = $group.DisplayName
				}

				#Create group; try/catch for error handling
				try {
					if ($group.SecurityEnabled -eq "True"){
						New-ADGroup -Name $group.DisplayName -DisplayName $group.DisplayName -SamAccountName $group.SamAccountName -Description $group.Description -GroupCategory Security -GroupScope Universal -ErrorAction SilentlyContinue
					}else{
						New-ADGroup -Name $group.DisplayName -DisplayName $group.DisplayName -SamAccountName $group.SamAccountName -Description $group.Description -GroupCategory Distribution -GroupScope Universal -ErrorAction SilentlyContinue
					}
				}catch{
					#Continue
				}

				if ($?){
					$displayName = $group.DisplayName
					$groupOut = Get-ADGroup -Filter 'Name -eq $displayName' -Properties Mail
					$group.AdObjectGUID = $groupOut.ObjectGUID
					$group.AdDN = $groupOut.DistinguishedName
					$group.AdOU = ($groupOut.DistinguishedName -split "^(.+?),")[2]
					$group.ImmutableId = [System.Convert]::ToBase64String($($groupOut.ObjectGUID).ToByteArray())

					Write-Log "Created group: $($group.AdDN)"
					$group.Status = "Created"

					#Set email address
					if ($group.Mail -ne ""){
						Set-ADGroup -Identity $group.AdDN -Replace @{'mail'=$group.Mail} -ErrorAction SilentlyContinue

						if ($?){
								Write-Log "Set Mail: $($group.Mail)" -Indent 1
							}else{
								Write-Log "Failed setting Mail: $($group.Mail): $($Error[0].Exception.Message)" -Indent 1 -Level Error
						}
					}

					#Set ProxyAddresses
					if ($group.ProxyAddresses -ne ""){
						foreach ($proxyAddress in ($group.ProxyAddresses -split ';')){
							Set-ADGroup -Identity $group.AdDN -Add @{'proxyAddresses'=$proxyAddress} -ErrorAction SilentlyContinue

							if ($?){
								Write-Log "Added ProxyAddress: $proxyAddress" -Indent 1
							}else{
								Write-Log "Failed adding ProxyAddresses: $($proxyAddress): $($Error[0].Exception.Message)" -Indent 1 -Level Error
							}
						}
					}
				}else{
					Write-Log "Failed creating group: $($group.DisplayName): $($Error[0].Exception.Message)" -Level Error
				}

				#Add group members
				if ($group.Members -ne ""){
					foreach ($member in ($group.Members -split ';')){
						Add-ADGroupMember -Identity $group.DisplayName -Members (Get-ADUser -Filter 'UserPrincipalName -eq $member' -ErrorAction SilentlyContinue).DistinguishedName -ErrorAction SilentlyContinue

						if ($?){
							Write-Log "Added member: $member" -Indent 1
						}else{
							Write-Log "Failed adding member: $($member): $($Error[0].Exception.Message)" -Indent 1 -Level Error
						}
					}
				}
			}

			$aadGroups | Export-Csv -NoTypeInformation $GroupCSV
		}
	}

	#UPDATE AD OBJECTS
	if ($UpdateADObjects){
		#$LogPath = "AzureADUpdate.log"

		if ($IncludeUsers){
			Write-Log
			Write-Log "Updating attributes for users"
			Write-Log

			$aadUsers = Import-Csv $UserCSV

			foreach ($user in ($aadUsers | Where-Object {$_.Status -eq "Matched"})){
				Write-Log "Updating: $($user.UserPrincipalName)"

				#Set email address
				Set-ADUser -Identity $user.adDN -EmailAddress $user.Mail -ErrorAction SilentlyContinue

				if ($?){
					Write-Log "Set EmailAddress: $($user.Mail)" -Indent 1
				}else{
					Write-Log "Failed setting EmailAddress: $($user.Mail): $($Error[0].Exception.Message)" -Indent 1 -Level Error
				}

				#Set ProxyAddresses
				foreach ($proxyAddress in ($user.ProxyAddresses -split ';' | Where-Object {$_})){
					Set-ADUser -Identity $user.AdDN -Add @{ProxyAddresses=$proxyAddress} -ErrorAction SilentlyContinue

					if ($?){
						Write-Log "Added ProxyAddress: $proxyAddress" -Indent 1
					}else{
						Write-Log "Failed setting ProxyAddress: $($proxyAddress): $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}
				}
			}
		}

		if ($IncludeGroups){
			Write-Log
			Write-Log "Updating attributes for groups"
			Write-Log

			$aadGroups = Import-Csv $GroupCSV

			#Iterate through groups to update ProxyAddresses and Mail
			foreach ($group in ($aadGroups | Where-Object {$_.Status -eq "Matched"})){
				Write-Log "Updating group: $($group.AdDN)"

				#Set email address
				if ($group.Mail -ne ""){
					Set-ADGroup -Identity $group.AdDN -Replace @{'mail'=$group.Mail} -ErrorAction SilentlyContinue

					if ($?){
							Write-Log "Added Mail: $($group.Mail)" -Indent 1
						}else{
							Write-Log "Failed adding Mail: $($group.Mail): $($Error[0].Exception.Message)" -Indent 1 -Level Error
					}
				}

				#Set ProxyAddresses
				if ($group.ProxyAddresses -ne ""){
					foreach ($proxyAddress in ($group.ProxyAddresses -split ';')){
						Set-ADGroup -Identity $group.AdDN -Add @{'proxyAddresses'=$proxyAddress} -ErrorAction SilentlyContinue

						if ($?){
							Write-Log "Added ProxyAddress: $proxyAddress" -Indent 1
						}else{
							Write-Log "Failed adding ProxyAddresses: $($proxyAddress): $($Error[0].Exception.Message)" -Indent 1 -Level Error
						}
					}
				}

				#Add group members
				if ($group.Members -ne ""){
					foreach ($member in ($group.Members -split ';')){
						Add-ADGroupMember -Identity $group.AdDN -Members (Get-ADUser -Filter 'UserPrincipalName -eq $member' -ErrorAction SilentlyContinue).DistinguishedName -ErrorAction SilentlyContinue

						if ($?){
							Write-Log "Added member: $member" -Indent 1
						}else{
							Write-Log "Failed adding member: $($member): $($Error[0].Exception.Message)" -Indent 1 -Level Error
						}
					}
				}
			}
		}
	}
}

#UPDATE IMMUTABLEID IN ENTRA ID
if ($UpdateAzureAD){
	if (-not (Test-RequiredModule "Microsoft.Graph.Authentication", "Microsoft.Graph.Users")){
		return
	}
	if (-not (Connect-GraphSession -Scopes "User.ReadWrite.All")){
		return
	}

	if ($IncludeUsers){
		Write-Log
		Write-Log "Updating ImmutableId for users"
		Write-Log

		$aadUsers = Import-Csv $UserCSV

		#Users that matched or were created in step 2 or 3 have an ImmutableId
		foreach ($user in ($aadUsers | Where-Object {$_.ImmutableId -ne ""})){
			try{
				Update-MgUser -UserId $user.AzObjectId -OnPremisesImmutableId $user.ImmutableId -ErrorAction Stop
				Write-Log "Updated ImmutableId for user: $($user.UserPrincipalName) / $($user.AzObjectId) / $($user.ImmutableId)"
			}catch{
				Write-Log "Failed updating ImmutableId for user: $($user.UserPrincipalName) : $($_.Exception.Message)" -Level Error
			}
		}
	}
}
