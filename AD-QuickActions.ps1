<#
.SYNOPSIS
    Active Directory Quick Actions Menu Script.

.DESCRIPTION
    Interactive menu-driven toolkit for common Active Directory administration tasks
    including user/group inspection, comparison, onboarding copies, account unlocks,
    offboarding, inactivity reporting, interactive OU moves, and safe bulk computer cleanup.

    Every state-changing operation performs a dry-run preview first and prompts
    for confirmation before making any changes to Active Directory.

.NOTES
    Shared as a portfolio piece. Paths and values must be configured before use:
    copy config.example.psd1 to config.psd1 (next to this script) and set them
    for your own environment. See README.md.
#>

#Requires -Modules ActiveDirectory

if (-not (Get-Module -Name ActiveDirectory)) {
    Import-Module ActiveDirectory -ErrorAction Stop
}

#region Configuration
$ScriptConfig = @{
    # Leave blank to auto-discover from AD (or set explicit DistinguishedNames)
    ComputersOU       = ""
    DisabledUsersOU   = ""

    # Default file paths for Option 11 & CSV exports (dynamically resolves current user's Desktop)
    DeviceListPath    = Join-Path ([Environment]::GetFolderPath("Desktop")) "devices.csv" #Change this to change the auto enter in 11
    ExportDirectory   = [Environment]::GetFolderPath("Desktop")

    # Departments protected from bulk computer deletion (Option 11)
    # EXAMPLE VALUES ONLY - set these to your own department OU names before use.
    ExcludeDepartments = @(
        "IT",
        "Finance",
        "Presentation Devices",
        "No Department OU"
    )

    # Skip computers in Option 11 if AD LastLogonDate is within this many days
    RecentLogonGuardDays = 60
}

# Settings in an optional config.psd1 next to this script replace the defaults above.
# A file that cannot be read, or has an unknown setting name, stops the script so
# that Option 11 never runs with exclusions you did not intend.
if ($PSScriptRoot) {
    $configPath = Join-Path $PSScriptRoot "config.psd1"
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        $overrides = Import-PowerShellDataFile -LiteralPath $configPath -ErrorAction Stop
        foreach ($key in $overrides.Keys) {
            if (-not $ScriptConfig.ContainsKey($key)) {
                throw "Unknown setting '$key' in $configPath"
            }
            $value = $overrides[$key]
            # A blank string keeps the default
            if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
                continue
            }
            $ScriptConfig[$key] = $value
        }
    }
}
#endregion

#region Shared Helpers
function Write-SectionHeader {
    param(
        [Parameter(Mandatory)]
        [string]$Title,
        [ConsoleColor]$Color = [ConsoleColor]::Cyan
    )

    Write-Host "`n========================================" -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor $Color
    Write-Host "========================================" -ForegroundColor $Color
}

function Wait-ForKeyPress {
    Read-Host "`nPress Enter to continue" | Out-Null
}

function Confirm-Action {
    <#
    .SYNOPSIS
        Prompts for confirmation. Pressing Enter alone accepts by default unless
        -RequireDeleteWord is specified for destructive bulk operations.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        [switch]$RequireDeleteWord
    )

    if ($RequireDeleteWord) {
        $response = Read-Host "$Message (type DELETE to confirm)"
        return ($response -ceq "DELETE")
    }

    $response = Read-Host "$Message [Y/n] (Enter to accept)"
    $trimmed = $response.Trim()
    return ([string]::IsNullOrEmpty($trimmed) -or $trimmed -match '^(y|yes)$')
}

function Resolve-ADUserSafe {
    param(
        [string]$Prompt = "Enter username (SamAccountName)",
        [string]$Identity,
        [string[]]$Properties = @("DisplayName", "Enabled", "DistinguishedName")
    )

    if ([string]::IsNullOrWhiteSpace($Identity)) {
        $Identity = Read-Host $Prompt
    }
    $Identity = $Identity.Trim()

    if ([string]::IsNullOrWhiteSpace($Identity)) {
        Write-Warning "No username provided."
        return $null
    }

    try {
        return Get-ADUser -Identity $Identity -Properties $Properties -ErrorAction Stop
    }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        Write-Host "User '$Identity' was not found in Active Directory." -ForegroundColor Red
        return $null
    }
    catch {
        Write-Host "Error looking up '$Identity': $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Get-CNFromDN {
    param([string]$DistinguishedName)

    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) {
        return ""
    }
    # Handles escaped characters such as "CN=Smith\, John,OU=..."
    if ($DistinguishedName -match '^CN=((?:\\.|[^,\\])+)') {
        return $Matches[1] -replace '\\(.)', '$1'
    }
    return $DistinguishedName
}

function Get-ParentDN {
    param([string]$DistinguishedName)
    # Split on the first comma that is not escaped (e.g. CN=Smith\, John,OU=...)
    $parts = $DistinguishedName -split '(?<!\\),', 2
    if ($parts.Count -eq 2) { return $parts[1] }
    return ""
}

function New-TempPassword {
    <#
    .SYNOPSIS
        Generates a random temporary password (no look-alike characters) that
        always contains upper, lower, digit and symbol characters.
    #>
    param([int]$Length = 14)

    $sets = @(
        'ABCDEFGHJKLMNPQRSTUVWXYZ',
        'abcdefghijkmnpqrstuvwxyz',
        '23456789',
        '!@#%*?-+='
    )
    $all = -join $sets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object byte[] 4

    $nextIndex = {
        param([int]$Max)
        $rng.GetBytes($buffer)
        [int]([BitConverter]::ToUInt32($buffer, 0) % [uint32]$Max)
    }

    $chars = New-Object System.Collections.Generic.List[char]
    foreach ($set in $sets) {
        $chars.Add($set[(& $nextIndex $set.Length)])
    }
    while ($chars.Count -lt $Length) {
        $chars.Add($all[(& $nextIndex $all.Length)])
    }

    # Fisher-Yates shuffle so the guaranteed characters aren't always first
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = & $nextIndex ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }

    $rng.Dispose()
    return -join $chars
}

function Resolve-TargetOU {
    param(
        # Not Mandatory: the config defaults are "" and PowerShell refuses to bind an
        # empty string to a Mandatory [string] parameter, which broke options 7, 9 and 10.
        [string]$ConfiguredDN,
        [Parameter(Mandatory)]
        [string]$SearchPattern,
        [Parameter(Mandatory)]
        [string]$Label,
        [string]$RootExactName,
        [switch]$FallbackToComputersContainer
    )

    if (-not [string]::IsNullOrWhiteSpace($ConfiguredDN)) {
        try {
            $ou = Get-ADOrganizationalUnit -Identity $ConfiguredDN -ErrorAction Stop
            return $ou.DistinguishedName
        }
        catch {
            Write-Warning "Configured $Label ('$ConfiguredDN') could not be found: $($_.Exception.Message)"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($RootExactName)) {
        $domainDN = $null
        try {
            $domainDN = (Get-ADDomain -ErrorAction Stop).DistinguishedName
        }
        catch {
            # Fall through to wildcard search
        }

        if ($domainDN) {
            foreach ($prefix in @("OU", "CN")) {
                $candidateDN = "$prefix=$RootExactName,$domainDN"
                # Get-ADObject -Identity throws a terminating error when not found
                # (ignores SilentlyContinue), so each candidate needs its own try/catch.
                try {
                    $found = Get-ADObject -Identity $candidateDN -ErrorAction Stop
                    Write-Host "Auto-detected $Label`: $($found.DistinguishedName)" -ForegroundColor DarkCyan
                    return $found.DistinguishedName
                }
                catch {
                    continue
                }
            }
        }
    }

    $ouMatches = @(
        Get-ADOrganizationalUnit -Filter "Name -like '$SearchPattern'" -Properties CanonicalName -ErrorAction SilentlyContinue |
            Sort-Object CanonicalName
    )

    if ($ouMatches.Count -eq 1) {
        Write-Host "Auto-detected $Label`: $($ouMatches[0].DistinguishedName)" -ForegroundColor DarkCyan
        return $ouMatches[0].DistinguishedName
    }

    $forceManual = $false
    if ($ouMatches.Count -gt 1) {
        Write-Host "`nMultiple OUs matched for $Label`:" -ForegroundColor Yellow
        for ($i = 0; $i -lt $ouMatches.Count; $i++) {
            Write-Host "  $($i + 1). $($ouMatches[$i].Name) ($($ouMatches[$i].DistinguishedName))"
        }
        $pick = Read-Host "Select number (or press Enter to enter DN manually)"
        $index = 0
        if ([int]::TryParse($pick, [ref]$index) -and $index -ge 1 -and $index -le $ouMatches.Count) {
            return $ouMatches[$index - 1].DistinguishedName
        }
        # The prompt promises manual DN entry, so don't silently fall back.
        $forceManual = $true
    }

    if ($FallbackToComputersContainer -and -not $forceManual) {
        $domain = Get-ADDomain -ErrorAction Stop
        Write-Host "Using default Computers container: $($domain.ComputersContainer)" -ForegroundColor DarkCyan
        return $domain.ComputersContainer
    }

    $manualDN = (Read-Host "Enter DistinguishedName for $Label").Trim()
    if ([string]::IsNullOrWhiteSpace($manualDN)) {
        return $null
    }

    try {
        $verified = Get-ADOrganizationalUnit -Identity $manualDN -ErrorAction Stop
        return $verified.DistinguishedName
    }
    catch {
        Write-Host "Invalid OU DistinguishedName '$manualDN': $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Export-ReportToCsv {
    param(
        [Parameter(Mandatory)]
        [object[]]$Data,
        [Parameter(Mandatory)]
        [string]$FilePrefix
    )

    if (-not $Data -or $Data.Count -eq 0) {
        return
    }

    $answer = (Read-Host "`nExport results to CSV? [y/N]").Trim()
    if ($answer -match '^(y|yes)$') {
        $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
        $path = Join-Path $ScriptConfig.ExportDirectory "${FilePrefix}_${timestamp}.csv"
        $Data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
        Write-Host "Exported to: $path" -ForegroundColor Green
    }
}
#endregion

#region Option 1: Check AD User Groups
function Get-ADUserGroups {
    [CmdletBinding()]
    param([string]$Username)

    Write-SectionHeader -Title "Check AD User Groups"
    $user = Resolve-ADUserSafe -Identity $Username -Properties @("DisplayName", "Enabled", "MemberOf")
    if (-not $user) {
        Wait-ForKeyPress
        return
    }

    Write-Host "`nUser: $($user.DisplayName) ($($user.SamAccountName)) | Enabled: $($user.Enabled)" -ForegroundColor White

    $groups = @()
    try {
        $groups = @(
            Get-ADPrincipalGroupMembership -Identity $user.DistinguishedName -ErrorAction Stop |
                Select-Object Name, GroupScope, GroupCategory, DistinguishedName |
                Sort-Object Name
        )
    }
    catch {
        # Fallback to MemberOf if primary group lookup fails across domains
        $groups = @(
            $user.MemberOf | ForEach-Object {
                # Capture the DN now: inside catch{}, $_ becomes the error record.
                $groupDN = [string]$_
                try {
                    Get-ADGroup -Identity $groupDN -ErrorAction Stop |
                        Select-Object Name, GroupScope, GroupCategory, DistinguishedName
                }
                catch {
                    [PSCustomObject]@{
                        Name              = Get-CNFromDN $groupDN
                        GroupScope        = "Unknown"
                        GroupCategory     = "Unknown"
                        DistinguishedName = $groupDN
                    }
                }
            } | Sort-Object Name
        )
    }

    if ($groups.Count -eq 0) {
        Write-Host "User is not a member of any groups." -ForegroundColor Yellow
    }
    else {
        Write-Host "Total Groups: $($groups.Count)" -ForegroundColor Green
        $groups | Format-Table Name, GroupScope, GroupCategory -AutoSize
    }

    Wait-ForKeyPress
}
#endregion

#region Option 2: Check AD User Attributes
function Get-ADUserAttributes {
    [CmdletBinding()]
    param([string]$Username)

    Write-SectionHeader -Title "Check AD User Attributes"
    $user = Resolve-ADUserSafe -Identity $Username -Properties @("*")
    if (-not $user) {
        Wait-ForKeyPress
        return
    }

    $managerName = if ($user.Manager) { Get-CNFromDN $user.Manager } else { "" }

    $summary = [PSCustomObject]@{
        SamAccountName        = $user.SamAccountName
        DisplayName           = $user.DisplayName
        UserPrincipalName     = $user.UserPrincipalName
        EmailAddress          = $user.EmailAddress
        Title                 = $user.Title
        Department            = $user.Department
        Company               = $user.Company
        Office                = $user.Office
        Manager               = $managerName
        TelephoneNumber       = $user.TelephoneNumber
        Enabled               = $user.Enabled
        LockedOut             = $user.LockedOut
        PasswordLastSet       = $user.PasswordLastSet
        PasswordExpired       = $user.PasswordExpired
        LastLogonDate         = $user.LastLogonDate
        AccountExpirationDate = $user.AccountExpirationDate
        Description           = $user.Description
        DistinguishedName     = $user.DistinguishedName
    }

    $summary | Format-List

    $showAll = (Read-Host "Show all populated AD attributes? [y/N]").Trim()
    if ($showAll -match '^(y|yes)$') {
        # Walk the AD attributes themselves (not PSObject metadata) and flatten
        # multi-valued attributes so they display as text instead of type names.
        $rows = foreach ($propName in ($user.PropertyNames | Sort-Object)) {
            $value = $user.$propName
            if ($null -eq $value) { continue }

            if ($value -is [byte[]]) {
                $text = "<binary, $($value.Length) bytes>"
            }
            elseif ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
                $items = @(foreach ($v in $value) { if ($v -is [byte[]]) { "<binary>" } else { [string]$v } })
                if ($items.Count -eq 0) { continue }
                $text = $items -join "; "
            }
            else {
                $text = [string]$value
            }

            if ([string]::IsNullOrWhiteSpace($text)) { continue }
            [PSCustomObject]@{ Name = $propName; Value = $text }
        }
        $rows | Format-Table -AutoSize -Wrap
    }

    Wait-ForKeyPress
}
#endregion

#region Option 3: Compare 2 AD Users Groups
function Compare-ADUserGroups {
    [CmdletBinding()]
    param(
        [string]$UserName1,
        [string]$UserName2
    )

    Write-SectionHeader -Title "Compare 2 AD Users Groups"
    $user1 = Resolve-ADUserSafe -Prompt "First Username" -Identity $UserName1 -Properties @("DisplayName", "MemberOf")
    if (-not $user1) { Wait-ForKeyPress; return }

    $user2 = Resolve-ADUserSafe -Prompt "Second Username" -Identity $UserName2 -Properties @("DisplayName", "MemberOf")
    if (-not $user2) { Wait-ForKeyPress; return }

    $groups1 = if ($user1.MemberOf) { @($user1.MemberOf) } else { @() }
    $groups2 = if ($user2.MemberOf) { @($user2.MemberOf) } else { @() }

    # Compare-Object throws when either side is an empty array (e.g. a user whose only
    # group is the primary "Domain Users"), so compare the lists directly.
    $onlyUser1 = @($groups1 | Where-Object { $_ -notin $groups2 })
    $onlyUser2 = @($groups2 | Where-Object { $_ -notin $groups1 })
    $sharedCount = @($groups1 | Where-Object { $_ -in $groups2 }).Count
    $diffCount = $onlyUser1.Count + $onlyUser2.Count

    if ($diffCount -eq 0) {
        Write-Host "`n$($user1.SamAccountName) and $($user2.SamAccountName) have identical direct group memberships ($($groups1.Count) groups)." -ForegroundColor Green
        Wait-ForKeyPress
        return
    }

    Write-Host "`nShared groups: $sharedCount | Differences: $diffCount" -ForegroundColor Cyan
    Write-Host "(Primary group, usually Domain Users, is not listed in MemberOf and is not compared.)" -ForegroundColor DarkGray

    $table = @(
        $onlyUser1 | ForEach-Object {
            [PSCustomObject]@{ Membership = "Only $($user1.SamAccountName)"; GroupName = Get-CNFromDN $_ }
        }
        $onlyUser2 | ForEach-Object {
            [PSCustomObject]@{ Membership = "Only $($user2.SamAccountName)"; GroupName = Get-CNFromDN $_ }
        }
    ) | Sort-Object Membership, GroupName

    $table | Format-Table -AutoSize
    Wait-ForKeyPress
}
#endregion

#region Option 4: Copy Groups from User1 to User2
function Copy-ADUserGroups {
    [CmdletBinding()]
    param(
        [string]$SourceUser,
        [string]$TargetUser
    )

    Write-SectionHeader -Title "Copy Groups from User 1 to User 2"
    $user1 = Resolve-ADUserSafe -Prompt "Source Username (copy FROM)" -Identity $SourceUser -Properties @("DisplayName", "MemberOf")
    if (-not $user1) { Wait-ForKeyPress; return }

    $user2 = Resolve-ADUserSafe -Prompt "Target Username (copy TO)" -Identity $TargetUser -Properties @("DisplayName", "MemberOf")
    if (-not $user2) { Wait-ForKeyPress; return }

    if ($user1.DistinguishedName -eq $user2.DistinguishedName) {
        Write-Warning "Source and target user are the same account."
        Wait-ForKeyPress
        return
    }

    $groups1 = if ($user1.MemberOf) { @($user1.MemberOf) } else { @() }
    $groups2 = if ($user2.MemberOf) { @($user2.MemberOf) } else { @() }
    $missingGroups = @($groups1 | Where-Object { $_ -notin $groups2 })
    if ($missingGroups.Count -eq 0) {
        Write-Host "`n$($user2.SamAccountName) already belongs to all groups that $($user1.SamAccountName) has." -ForegroundColor Green
        Wait-ForKeyPress
        return
    }

    $privilegedGroupNames = @(
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
        "Account Operators", "Server Operators", "Backup Operators", "Print Operators",
        "Group Policy Creator Owners", "DnsAdmins", "Key Admins", "Enterprise Key Admins"
    )

    Write-Host "`n[DRY RUN PREVIEW] Groups to add to $($user2.SamAccountName) ($($missingGroups.Count)):" -ForegroundColor Yellow
    foreach ($groupDN in $missingGroups) {
        $groupName = Get-CNFromDN $groupDN
        if ($groupName -in $privilegedGroupNames) {
            Write-Host "  + $groupName   [PRIVILEGED GROUP]" -ForegroundColor Red
        }
        else {
            Write-Host "  + $groupName"
        }
    }

    if (-not (Confirm-Action -Message "`nContinue and add these $($missingGroups.Count) group(s) to $($user2.SamAccountName)?")) {
        Write-Host "Cancelled." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    $added = 0
    $failed = 0
    foreach ($groupDN in $missingGroups) {
        $groupName = Get-CNFromDN $groupDN
        try {
            Add-ADGroupMember -Identity $groupDN -Members $user2.DistinguishedName -ErrorAction Stop
            Write-Host "Added to: $groupName" -ForegroundColor Green
            $added++
        }
        catch {
            Write-Host "Failed to add to '$groupName': $($_.Exception.Message)" -ForegroundColor Red
            $failed++
        }
    }

    Write-Host "`nSummary: $added succeeded, $failed failed." -ForegroundColor Cyan
    Wait-ForKeyPress
}
#endregion

#region Option 5: Copy Attributes from User1 to User2
function Copy-ADUserAttributes {
    [CmdletBinding()]
    param(
        [string]$SourceUser,
        [string]$TargetUser
    )

    Write-SectionHeader -Title "Copy Attributes from User 1 to User 2"

    $copyableProps = @(
        "Title", "Department", "Company", "Office", "Description",
        "StreetAddress", "City", "State", "PostalCode", "Manager"
    )
    # Country is three linked LDAP attributes (c = "US", co = "United States",
    # countryCode = 840). Set-ADUser -Country only writes "c", which leaves ADUC
    # showing a blank/mismatched country, so all three are copied together.
    $countryAttrs = @("c", "co", "countryCode")
    $fetchProps = $copyableProps + $countryAttrs

    $user1 = Resolve-ADUserSafe -Prompt "Source Username (copy FROM)" -Identity $SourceUser -Properties $fetchProps
    if (-not $user1) { Wait-ForKeyPress; return }

    $user2 = Resolve-ADUserSafe -Prompt "Target Username (copy TO)" -Identity $TargetUser -Properties $fetchProps
    if (-not $user2) { Wait-ForKeyPress; return }

    if ($user1.DistinguishedName -eq $user2.DistinguishedName) {
        Write-Warning "Source and target user are the same account."
        Wait-ForKeyPress
        return
    }

    $changes = @()
    $setParams = @{}

    foreach ($prop in $copyableProps) {
        $srcVal = $user1.$prop
        $dstVal = $user2.$prop

        if (-not [string]::IsNullOrWhiteSpace($srcVal) -and ($srcVal -ne $dstVal)) {
            $displaySrc = if ($prop -eq "Manager") { Get-CNFromDN $srcVal } else { $srcVal }
            $displayDst = if ($prop -eq "Manager" -and $dstVal) { Get-CNFromDN $dstVal } else { $dstVal }

            $changes += [PSCustomObject]@{
                Attribute     = $prop
                SourceValue   = $displaySrc
                CurrentTarget = if ($displayDst) { $displayDst } else { "<empty>" }
            }
            $setParams[$prop] = $srcVal
        }
    }

    $countryReplace = @{}
    if (-not [string]::IsNullOrWhiteSpace($user1.c) -and $user1.c -ne $user2.c) {
        foreach ($attr in $countryAttrs) {
            if ($null -ne $user1.$attr -and "$($user1.$attr)" -ne "") {
                $countryReplace[$attr] = $user1.$attr
            }
        }
        $changes += [PSCustomObject]@{
            Attribute     = "Country"
            SourceValue   = "$($user1.c) ($($user1.co))"
            CurrentTarget = if ($user2.c) { "$($user2.c) ($($user2.co))" } else { "<empty>" }
        }
    }

    if ($changes.Count -eq 0) {
        Write-Host "`nNo differing non-empty template attributes to copy." -ForegroundColor Green
        Wait-ForKeyPress
        return
    }

    Write-Host "`n[DRY RUN PREVIEW] Planned attribute updates for $($user2.SamAccountName):" -ForegroundColor Yellow
    $changes | Format-Table -AutoSize

    if (-not (Confirm-Action -Message "Continue and apply these $($changes.Count) attribute(s) to $($user2.SamAccountName)?")) {
        Write-Host "Cancelled." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    try {
        if ($countryReplace.Count -gt 0) {
            $setParams["Replace"] = $countryReplace
        }
        Set-ADUser -Identity $user2.DistinguishedName @setParams -ErrorAction Stop
        Write-Host "Attributes copied successfully to $($user2.SamAccountName)." -ForegroundColor Green
    }
    catch {
        Write-Host "Failed to copy attributes: $($_.Exception.Message)" -ForegroundColor Red
    }

    Wait-ForKeyPress
}
#endregion

#region Option 6: Unlock Account & Optional Temp Password Reset
function Unlock-ADUserAccount {
    [CmdletBinding()]
    param([string]$Username)

    Write-SectionHeader -Title "Unlock AD User Account"
    $props = @("DisplayName", "Enabled", "LockedOut", "BadLogonCount", "LastBadPasswordAttempt", "PasswordLastSet", "PasswordNeverExpires")
    $user = Resolve-ADUserSafe -Identity $Username -Properties $props
    if (-not $user) { Wait-ForKeyPress; return }

    Write-Host "`nUser: $($user.DisplayName) ($($user.SamAccountName))" -ForegroundColor White
    Write-Host "Enabled: $($user.Enabled) | LockedOut: $($user.LockedOut) | BadLogonCount: $($user.BadLogonCount)"
    Write-Host "LastBadPasswordAttempt: $($user.LastBadPasswordAttempt)"

    if ($user.LockedOut) {
        Write-Host "`n[DRY RUN PREVIEW] Would unlock account: $($user.SamAccountName)" -ForegroundColor Yellow
        if (Confirm-Action -Message "Continue and unlock $($user.SamAccountName)?") {
            try {
                Unlock-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
                Write-Host "Account unlocked: $($user.SamAccountName)" -ForegroundColor Green
            }
            catch {
                Write-Host "Failed to unlock account: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
    else {
        Write-Host "`nAccount is not currently locked out." -ForegroundColor Green
    }

    $resetChoice = (Read-Host "`nReset password to temporary password? [y/N]").Trim()
    if ($resetChoice -match '^(y|yes)$') {
        # Random per reset: a date-based pattern is guessable by anyone who knows it.
        $tempPassword = New-TempPassword
        Write-Host "`n[DRY RUN PREVIEW] Temporary password will be set to: $tempPassword (ChangePasswordAtLogon = True)" -ForegroundColor Yellow
        if ($user.PasswordNeverExpires) {
            Write-Host "Note: 'Password never expires' is set on this account, so AD will not allow 'must change at next logon'." -ForegroundColor DarkYellow
        }

        if (Confirm-Action -Message "Continue with password reset for $($user.SamAccountName)?") {
            $resetOk = $false
            try {
                $securePass = ConvertTo-SecureString -String $tempPassword -AsPlainText -Force
                Set-ADAccountPassword -Identity $user.DistinguishedName -Reset -NewPassword $securePass -ErrorAction Stop
                $resetOk = $true
                Write-Host "Password reset complete. Temp password: $tempPassword" -ForegroundColor Green
            }
            catch {
                Write-Host "Failed to reset password: $($_.Exception.Message)" -ForegroundColor Red
            }

            if ($resetOk) {
                try {
                    Set-ADUser -Identity $user.DistinguishedName -ChangePasswordAtLogon $true -ErrorAction Stop
                    Write-Host "User must change password at next logon." -ForegroundColor Green
                }
                catch {
                    Write-Host "Password WAS reset, but 'must change at next logon' could not be set: $($_.Exception.Message)" -ForegroundColor Yellow
                }
            }
        }
    }

    Wait-ForKeyPress
}
#endregion

#region Option 7: Disable Account & Move to Terminated Employees Users OU
function Disable-ADUserAccount {
    [CmdletBinding()]
    param([string]$Username)

    Write-SectionHeader -Title "Disable AD User Account & Move OU"
    $user = Resolve-ADUserSafe -Identity $Username -Properties @("DisplayName", "Department", "Title", "Enabled", "DistinguishedName", "ProtectedFromAccidentalDeletion")
    if (-not $user) { Wait-ForKeyPress; return }

    $disabledOU = Resolve-TargetOU -ConfiguredDN $ScriptConfig.DisabledUsersOU -SearchPattern "*Terminated*" -RootExactName "Terminated" -Label "Terminated Employees"
    if (-not $disabledOU) {
        Write-Warning "No target Disabled Users OU resolved. Operation cancelled."
        Wait-ForKeyPress
        return
    }

    $alreadyInOU = (Get-ParentDN $user.DistinguishedName) -eq $disabledOU
    $wasProtected = [bool]$user.ProtectedFromAccidentalDeletion

    if (-not $user.Enabled -and $alreadyInOU) {
        Write-Host "`n$($user.SamAccountName) is already disabled and already in '$disabledOU'. Nothing to do." -ForegroundColor Green
        Wait-ForKeyPress
        return
    }

    Write-Host "`n[DRY RUN PREVIEW]" -ForegroundColor Yellow
    Write-Host "  Target User : $($user.DisplayName) ($($user.SamAccountName))" -ForegroundColor White
    Write-Host "  Action 1    : $(if ($user.Enabled) { 'Disable account' } else { 'Already disabled (no change)' })"
    if ($alreadyInOU) {
        Write-Host "  Action 2    : Already in '$disabledOU' (no move)"
    }
    else {
        Write-Host "  Action 2    : Move from '$($user.DistinguishedName)' -> '$disabledOU'"
        if ($wasProtected) {
            Write-Host "                (protected from accidental deletion - cleared for the move, then re-applied)" -ForegroundColor DarkYellow
        }
    }

    if (-not (Confirm-Action -Message "`nContinue and disable/move $($user.SamAccountName)?")) {
        Write-Host "Cancelled." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    if ($user.Enabled) {
        try {
            Disable-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
            Write-Host "Disabled account: $($user.SamAccountName)" -ForegroundColor Green
        }
        catch {
            Write-Host "Failed to disable account (no move attempted): $($_.Exception.Message)" -ForegroundColor Red
            Wait-ForKeyPress
            return
        }
    }
    else {
        Write-Host "Account was already disabled." -ForegroundColor DarkYellow
    }

    if (-not $alreadyInOU) {
        $currentDN = $user.DistinguishedName
        try {
            if ($wasProtected) {
                Set-ADObject -Identity $currentDN -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
            }
            $movedObj = Move-ADObject -Identity $currentDN -TargetPath $disabledOU -PassThru -ErrorAction Stop
            $currentDN = $movedObj.DistinguishedName
            Write-Host "Moved account to: $disabledOU" -ForegroundColor Green
        }
        catch {
            Write-Host "Account is DISABLED but the move failed: $($_.Exception.Message)" -ForegroundColor Red
        }
        finally {
            if ($wasProtected) {
                try {
                    Set-ADObject -Identity $currentDN -ProtectedFromAccidentalDeletion $true -ErrorAction Stop
                }
                catch {
                    Write-Warning "Could not re-apply accidental-deletion protection: $($_.Exception.Message)"
                }
            }
        }
    }

    Wait-ForKeyPress
}
#endregion

#region Option 10: Inactive Computers in Computers OU
function Get-InactiveADComputers {
    [CmdletBinding()]
    param()

    Write-SectionHeader -Title "Inactive Computers in Computers OU"
    $computersOU = Resolve-TargetOU -ConfiguredDN $ScriptConfig.ComputersOU -SearchPattern "*Computer*" -RootExactName "Computers_OU" -Label "Computers_OU" -FallbackToComputersContainer
    if (-not $computersOU) { Wait-ForKeyPress; return }

    Write-Host "Select inactivity threshold:"
    Write-Host "  1. Over 6 months (180 days)"
    Write-Host "  2. Over 12 months (365 days)"
    $pick = (Read-Host "Choice [1/2]").Trim()

    $days = switch ($pick) {
        "1" { 180 }
        "2" { 365 }
        default {
            Write-Warning "Invalid selection, defaulting to 180 days."
            180
        }
    }

    $cutoff = (Get-Date).AddDays(-$days)
    Write-Host "`nSearching '$computersOU' for computers inactive since before $($cutoff.ToString('yyyy-MM-dd'))..." -ForegroundColor Cyan

    try {
        $computers = @(
            Get-ADComputer -SearchBase $computersOU -Filter * -Properties LastLogonDate, OperatingSystem, Enabled, CanonicalName, WhenCreated -ErrorAction Stop |
                Where-Object {
                    ($_.LastLogonDate -and $_.LastLogonDate -lt $cutoff) -or
                    (-not $_.LastLogonDate -and $_.WhenCreated -lt $cutoff)
                } |
                Select-Object Name, Enabled, LastLogonDate, WhenCreated, OperatingSystem, CanonicalName, DistinguishedName |
                Sort-Object LastLogonDate
        )
    }
    catch {
        Write-Host "Query failed: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    Write-Host "Found $($computers.Count) inactive computer(s)." -ForegroundColor Green
    if ($computers.Count -gt 0) {
        $computers | Format-Table Name, Enabled, LastLogonDate, OperatingSystem -AutoSize
        Export-ReportToCsv -Data $computers -FilePrefix "InactiveComputers_${days}d"
    }

    Wait-ForKeyPress
}
#endregion

#region Option 8: Inactive AD Users
function Get-InactiveADUsers {
    [CmdletBinding()]
    param()

    Write-SectionHeader -Title "Inactive AD Users"
    Write-Host "Select inactivity threshold:"
    Write-Host "  1. Over 6 months (180 days)"
    Write-Host "  2. Over 12 months (365 days)"
    $pick = (Read-Host "Choice [1/2]").Trim()

    $days = switch ($pick) {
        "1" { 180 }
        "2" { 365 }
        default {
            Write-Warning "Invalid selection, defaulting to 180 days."
            180
        }
    }

    $includeDisabled = (Read-Host "Include already-disabled users? [y/N]").Trim() -match '^(y|yes)$'
    $cutoff = (Get-Date).AddDays(-$days)
    Write-Host "`nSearching AD users inactive since before $($cutoff.ToString('yyyy-MM-dd'))..." -ForegroundColor Cyan

    try {
        $users = @(
            Get-ADUser -Filter * -Properties LastLogonDate, Enabled, Department, Title, WhenCreated, PasswordLastSet -ErrorAction Stop |
                Where-Object {
                    ($includeDisabled -or $_.Enabled) -and (
                        ($_.LastLogonDate -and $_.LastLogonDate -lt $cutoff) -or
                        (-not $_.LastLogonDate -and $_.WhenCreated -lt $cutoff)
                    )
                } |
                Select-Object SamAccountName, DisplayName, Enabled, Department, LastLogonDate, PasswordLastSet, WhenCreated |
                Sort-Object LastLogonDate
        )
    }
    catch {
        Write-Host "Query failed: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    Write-Host "Found $($users.Count) inactive user(s)." -ForegroundColor Green
    if ($users.Count -gt 0) {
        $users | Format-Table SamAccountName, DisplayName, Enabled, Department, LastLogonDate -AutoSize
        Export-ReportToCsv -Data $users -FilePrefix "InactiveUsers_${days}d"
    }

    Wait-ForKeyPress
}
#endregion

#region Option 9: Move PC via Prefix & Numeric OU Explorer
function Select-OUWithNumericExplorer {
    param(
        [Parameter(Mandatory)]
        [string]$StartOU,
        [string]$DomainRootDN
    )

    $history = New-Object 'System.Collections.Generic.Stack[string]'
    $currentOU = $StartOU

    while ($true) {
        Write-Host "`nCurrent OU: $currentOU" -ForegroundColor Cyan

        $childOUs = @(
            Get-ADOrganizationalUnit -SearchBase $currentOU -SearchScope OneLevel -Filter * -ErrorAction SilentlyContinue |
                Sort-Object Name
        )

        if ($childOUs.Count -eq 0) {
            Write-Host "  (No sub-OUs under this location)" -ForegroundColor DarkGray
        }
        else {
            for ($i = 0; $i -lt $childOUs.Count; $i++) {
                Write-Host ("  {0}. {1}" -f ($i + 1), $childOUs[$i].Name)
            }
        }

        Write-Host "  0. [SELECT THIS OU] Place computer(s) here" -ForegroundColor Green
        if ($history.Count -gt 0) {
            Write-Host "  B. Go back to previous OU" -ForegroundColor Yellow
        }
        if ($DomainRootDN -and $currentOU -ne $DomainRootDN) {
            Write-Host "  R. Jump to domain root" -ForegroundColor Yellow
        }
        Write-Host "  C. Cancel" -ForegroundColor Red

        $choice = (Read-Host "Select option").Trim()

        if ($choice -eq "0") {
            return $currentOU
        }
        elseif ($choice -match '^(c|cancel)$') {
            return $null
        }
        elseif ($choice -match '^(b|back)$' -and $history.Count -gt 0) {
            $currentOU = $history.Pop()
        }
        elseif ($choice -match '^(r|root)$' -and $DomainRootDN -and $currentOU -ne $DomainRootDN) {
            $history.Push($currentOU)
            $currentOU = $DomainRootDN
        }
        else {
            $index = 0
            if ([int]::TryParse($choice, [ref]$index) -and $index -ge 1 -and $index -le $childOUs.Count) {
                $history.Push($currentOU)
                $currentOU = $childOUs[$index - 1].DistinguishedName
            }
            else {
                Write-Host "Invalid selection." -ForegroundColor Red
            }
        }
    }
}

function Move-ADComputerInteractive {
    [CmdletBinding()]
    param()

    Write-SectionHeader -Title "Move PC via Prefix & Numeric OU Explorer"

    try {
        $domainDN = (Get-ADDomain -ErrorAction Stop).DistinguishedName
    }
    catch {
        Write-Host "Unable to contact the domain: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    $prefix = (Read-Host "Enter computer name or prefix (e.g. XXXXX-)").Trim()
    if ([string]::IsNullOrWhiteSpace($prefix)) {
        Write-Warning "No prefix entered."
        Wait-ForKeyPress
        return
    }

    # Search the whole domain: computers may live in CN=Computers, Computers_OU or any sub-OU.
    $escapedPrefix = $prefix.TrimEnd('*') -replace "'", "''"
    try {
        $compMatches = @(
            Get-ADComputer -Filter "Name -like '$escapedPrefix*'" -Properties CanonicalName, ProtectedFromAccidentalDeletion -ErrorAction Stop |
                Sort-Object Name
        )
    }
    catch {
        Write-Host "Computer search failed: $($_.Exception.Message)" -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    if ($compMatches.Count -eq 0) {
        Write-Host "No computers matching '$prefix*' found in the domain." -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    Write-Host "`nMatching computer(s):" -ForegroundColor Green
    for ($i = 0; $i -lt $compMatches.Count; $i++) {
        Write-Host ("  {0}. {1} ({2})" -f ($i + 1), $compMatches[$i].Name, $compMatches[$i].CanonicalName)
    }

    $selectedComputers = @()
    if ($compMatches.Count -eq 1) {
        $selectedComputers = @($compMatches[0])
    }
    else {
        $pick = (Read-Host "Select number to move, or 'A' for ALL matching").Trim()
        if ($pick -match '^(a|all)$') {
            $selectedComputers = $compMatches
        }
        else {
            $index = 0
            if ([int]::TryParse($pick, [ref]$index) -and $index -ge 1 -and $index -le $compMatches.Count) {
                $selectedComputers = @($compMatches[$index - 1])
            }
            else {
                Write-Host "Invalid selection." -ForegroundColor Red
                Wait-ForKeyPress
                return
            }
        }
    }

    $computersOU = Resolve-TargetOU -ConfiguredDN $ScriptConfig.ComputersOU -SearchPattern "*Computer*" -RootExactName "Computers_OU" -Label "Computers_OU" -FallbackToComputersContainer
    if (-not $computersOU) {
        $computersOU = $domainDN
    }

    $targetOU = Select-OUWithNumericExplorer -StartOU $computersOU -DomainRootDN $domainDN
    if (-not $targetOU) {
        Write-Host "Move cancelled." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    $alreadyThere = @($selectedComputers | Where-Object { (Get-ParentDN $_.DistinguishedName) -eq $targetOU })
    $toMove = @($selectedComputers | Where-Object { (Get-ParentDN $_.DistinguishedName) -ne $targetOU })

    if ($alreadyThere.Count -gt 0) {
        Write-Host "`nAlready in target OU (skipped):" -ForegroundColor DarkYellow
        $alreadyThere | ForEach-Object { Write-Host "  $($_.Name)" }
    }

    if ($toMove.Count -eq 0) {
        Write-Host "`nNothing to move." -ForegroundColor Green
        Wait-ForKeyPress
        return
    }

    Write-Host "`n[DRY RUN PREVIEW] Planned Move:" -ForegroundColor Yellow
    $toMove | ForEach-Object {
        $flag = if ($_.ProtectedFromAccidentalDeletion) { "  [protected - will be cleared for the move and re-applied]" } else { "" }
        Write-Host "  $($_.Name) -> $targetOU$flag"
    }

    if (-not (Confirm-Action -Message "`nContinue and move $($toMove.Count) computer(s)?")) {
        Write-Host "Move cancelled." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    $moved = 0
    $failed = 0
    foreach ($comp in $toMove) {
        $wasProtected = [bool]$comp.ProtectedFromAccidentalDeletion
        $currentDN = $comp.DistinguishedName
        try {
            if ($wasProtected) {
                Set-ADObject -Identity $currentDN -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
            }

            $movedObj = Move-ADObject -Identity $currentDN -TargetPath $targetOU -PassThru -ErrorAction Stop
            $currentDN = $movedObj.DistinguishedName
            Write-Host "Moved: $($comp.Name)" -ForegroundColor Green
            $moved++
        }
        catch {
            Write-Host "Failed to move $($comp.Name): $($_.Exception.Message)" -ForegroundColor Red
            $failed++
        }
        finally {
            if ($wasProtected) {
                try {
                    Set-ADObject -Identity $currentDN -ProtectedFromAccidentalDeletion $true -ErrorAction Stop
                }
                catch {
                    Write-Warning "Could not re-apply accidental-deletion protection on $($comp.Name): $($_.Exception.Message)"
                }
            }
        }
    }

    Write-Host "`nSummary: $moved moved, $failed failed, $($alreadyThere.Count) already in place." -ForegroundColor Cyan
    Wait-ForKeyPress
}
#endregion

#region Option 11: Remove Computers from List (NinjaOne > 6 Months)
function Read-ComputerNamesFromFile {
    param(
        [Parameter(Mandatory)]
        [string]$FilePath
    )

    $extension = [System.IO.Path]::GetExtension($FilePath).ToLowerInvariant()

    if ($extension -eq ".csv") {
        $rows = @(Import-Csv -Path $FilePath)
        if ($rows.Count -eq 0) {
            return @()
        }

        $firstColumn = ($rows[0].PSObject.Properties | Select-Object -First 1).Name
        Write-Host "Detected CSV input; reading column 1 ('$firstColumn')." -ForegroundColor DarkCyan

        return @(
            $rows |
                ForEach-Object { [string]$_.$firstColumn } |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -ne "" } |
                Select-Object -Unique
        )
    }

    return @(
        Get-Content -Path $FilePath |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -ne "" } |
            Select-Object -Unique
    )
}

function Remove-InactiveComputersFromList {
    [CmdletBinding()]
    param()

    Write-SectionHeader -Title "Remove Computers from List (NinjaOne > 6m)"

    $defaultInput = $ScriptConfig.DeviceListPath
    $inputPrompt = Read-Host "Input .csv or .txt path (Enter for '$defaultInput')"
    $inputFile = if ([string]::IsNullOrWhiteSpace($inputPrompt)) { $defaultInput } else { $inputPrompt.Trim().Trim('"') }

    if (-not (Test-Path $inputFile)) {
        Write-Host "Input file not found: $inputFile" -ForegroundColor Red
        Wait-ForKeyPress
        return
    }

    $outputCsv = Join-Path $ScriptConfig.ExportDirectory "ComputerGroups.csv"
    $computerNames = Read-ComputerNamesFromFile -FilePath $inputFile

    if ($computerNames.Count -eq 0) {
        Write-Host "Input file is empty." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    $results = @()
    $notFound = @()
    $recentCutoff = (Get-Date).AddDays(-$ScriptConfig.RecentLogonGuardDays)

    $domainControllers = @()
    $seenNames = @{}
    foreach ($rawName in $computerNames) {
        # NinjaOne and similar tools often export FQDNs (PC01.domain.local); AD wants PC01.
        $name = ($rawName -split '\.')[0]
        if ($seenNames.ContainsKey($name)) { continue }
        $seenNames[$name] = $true
        try {
            $computer = Get-ADComputer -Identity $name -Properties CanonicalName, LastLogonDate, Enabled, WhenCreated, PrimaryGroupID, OperatingSystem -ErrorAction Stop

            # Never offer domain controllers (516 = DCs, 521 = read-only DCs) for deletion.
            if ($computer.PrimaryGroupID -in 516, 521) {
                $domainControllers += $computer.Name
                continue
            }

            $parts = $computer.CanonicalName.Split('/')
            $department = if ($parts.Count -gt 3) { $parts[2] } else { "No Department OU" }
            # Treat a recent logon OR a recently created (just-staged, never logged on)
            # account as "recent" so neither is deleted.
            $isRecentLogon = ($null -ne $computer.LastLogonDate -and $computer.LastLogonDate -gt $recentCutoff) -or
                             ($null -eq $computer.LastLogonDate -and $computer.WhenCreated -gt $recentCutoff)

            $results += [PSCustomObject]@{
                ComputerName      = $computer.Name
                Department        = $department
                Enabled           = $computer.Enabled
                OperatingSystem   = $computer.OperatingSystem
                LastLogonDate     = $computer.LastLogonDate
                WhenCreated       = $computer.WhenCreated
                RecentADLogon     = $isRecentLogon
                DistinguishedName = $computer.DistinguishedName
            }
        }
        catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
            $notFound += $name
        }
        catch {
            Write-Warning "AD lookup error for $name : $($_.Exception.Message)"
            $notFound += $name
        }
    }

    $deptFiltered = @(
        $results | Where-Object {
            $_.Department -notin $ScriptConfig.ExcludeDepartments -and
            $_.DistinguishedName
        }
    )

    $recentLogonSkipped = @($deptFiltered | Where-Object { $_.RecentADLogon })
    $filteredResults = @($deptFiltered | Where-Object { -not $_.RecentADLogon })

    Write-SectionHeader -Title "COMPUTER LOOKUP RESULTS"
    Write-Host "Total computers in input file   : $($computerNames.Count)" -ForegroundColor White
    Write-Host "Found in Active Directory       : $($results.Count)" -ForegroundColor Green
    Write-Host "Not found in Active Directory   : $($notFound.Count)" -ForegroundColor Red
    Write-Host "Domain controllers (never deleted): $($domainControllers.Count)" -ForegroundColor Yellow
    Write-Host "Excluded by department          : $($results.Count - $deptFiltered.Count)" -ForegroundColor Yellow
    Write-Host "Skipped (logon/created < $($ScriptConfig.RecentLogonGuardDays)d): $($recentLogonSkipped.Count)" -ForegroundColor Yellow
    Write-Host "Eligible for deletion           : $($filteredResults.Count)" -ForegroundColor Cyan

    if ($notFound.Count -gt 0) {
        Write-SectionHeader -Title "COMPUTERS NOT FOUND IN AD" -Color Red
        $notFound | ForEach-Object { Write-Host "NOT FOUND: $_" -ForegroundColor Red }
    }

    if ($recentLogonSkipped.Count -gt 0) {
        Write-SectionHeader -Title "SKIPPED - RECENT AD LOGON OR CREATED (< $($ScriptConfig.RecentLogonGuardDays) DAYS)" -Color Yellow
        $recentLogonSkipped | Format-Table ComputerName, Department, Enabled, LastLogonDate, WhenCreated -AutoSize
    }

    if ($domainControllers.Count -gt 0) {
        Write-SectionHeader -Title "SKIPPED - DOMAIN CONTROLLERS" -Color Red
        $domainControllers | ForEach-Object { Write-Host "DC (skipped): $_" -ForegroundColor Red }
    }

    $filteredResults |
        Select-Object ComputerName, Department, Enabled, OperatingSystem, LastLogonDate, WhenCreated, DistinguishedName |
        Export-Csv -Path $outputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "`nFiltered results exported to: $outputCsv" -ForegroundColor Green

    if ($filteredResults.Count -eq 0) {
        Write-Host "`nNo eligible computer accounts found." -ForegroundColor Cyan
        Wait-ForKeyPress
        return
    }

    Write-Warning "`n[DRY RUN PREVIEW] The following $($filteredResults.Count) AD computer account(s) are eligible for permanent deletion:"
    $filteredResults | Format-Table ComputerName, Department, Enabled, OperatingSystem, LastLogonDate -AutoSize

    $servers = @($filteredResults | Where-Object { $_.OperatingSystem -like "*Server*" })
    if ($servers.Count -gt 0) {
        Write-Warning "$($servers.Count) of these are SERVER operating systems: $(($servers.ComputerName) -join ', ')"
    }

    if (-not (Confirm-Action -Message "PERMANENTLY remove these $($filteredResults.Count) account(s) and their BitLocker recovery records?" -RequireDeleteWord)) {
        Write-Host "`nDeletion cancelled. No AD accounts were removed." -ForegroundColor Yellow
        Wait-ForKeyPress
        return
    }

    $allowedChildClasses = @(
        "msFVE-RecoveryInformation",
        "mSMQConfiguration"
    )
    $auditLog = @()

    foreach ($item in $filteredResults) {
        $childCount = 0
        $status = ""
        $details = ""

        try {
            $verifiedComputer = Get-ADComputer -Identity $item.DistinguishedName -ErrorAction Stop
            if ($verifiedComputer.Name -cne $item.ComputerName) {
                $status = "Skipped - Verification Failed"
                $details = "AD Name '$($verifiedComputer.Name)' did not match '$($item.ComputerName)'."
                Write-Warning "Skipped $($item.ComputerName): Verification failed."
            }
            else {
                $childObjects = @(
                    Get-ADObject -SearchBase $verifiedComputer.DistinguishedName -SearchScope OneLevel -Filter * -ErrorAction Stop
                )
                $childCount = $childObjects.Count

                $unexpectedObjects = @(
                    $childObjects | Where-Object { $_.ObjectClass -notin $allowedChildClasses }
                )

                if ($unexpectedObjects.Count -gt 0) {
                    $status = "Skipped - Unexpected Child Objects"
                    $details = ($unexpectedObjects | ForEach-Object { "$($_.Name) ($($_.ObjectClass))" }) -join "; "
                    Write-Warning "Skipped $($item.ComputerName): Unexpected child objects found."
                    $unexpectedObjects | Select-Object Name, ObjectClass | Format-Table -AutoSize
                }
                else {
                    foreach ($child in $childObjects) {
                        Remove-ADObject -Identity $child.DistinguishedName -Confirm:$false -ErrorAction Stop
                    }

                    Remove-ADComputer -Identity $verifiedComputer.DistinguishedName -Confirm:$false -ErrorAction Stop
                    $status = "Deleted"
                    $details = "Removed computer and $childCount child record(s)."
                    Write-Host "Deleted: $($item.ComputerName) (including $childCount child record(s))" -ForegroundColor Green
                }
            }
        }
        catch {
            $status = "Failed"
            $details = $_.Exception.Message
            Write-Host "Failed to process $($item.ComputerName): $($_.Exception.Message)" -ForegroundColor Red
        }

        $auditLog += [PSCustomObject]@{
            Timestamp         = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            ComputerName      = $item.ComputerName
            Department        = $item.Department
            Enabled           = $item.Enabled
            LastLogonDate     = $item.LastLogonDate
            ChildObjectsCount = $childCount
            Status            = $status
            Details           = $details
            DistinguishedName = $item.DistinguishedName
        }
    }

    $auditPath = Join-Path $ScriptConfig.ExportDirectory ("DeletedComputers_{0}.csv" -f (Get-Date -Format "yyyyMMdd_HHmmss"))
    $auditLog | Export-Csv -Path $auditPath -NoTypeInformation -Encoding UTF8
    Write-Host "`nAudit log exported to: $auditPath" -ForegroundColor Cyan

    Write-Host "Process completed." -ForegroundColor Cyan
    Wait-ForKeyPress
}
#endregion

#region Menu & Entry Point
function Show-Menu {
    Clear-Host

    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host "             AD Quick Actions Menu" -ForegroundColor Cyan
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host "  -- Users --" -ForegroundColor DarkCyan
    Write-Host "  1.  Check AD User Groups"
    Write-Host "  2.  Check AD User Attributes"
    Write-Host "  3.  Compare 2 AD Users Groups"
    Write-Host "  4.  Copy Groups from User 1 to User 2"
    Write-Host "  5.  Copy Attributes from User 1 to User 2"
    Write-Host "  6.  Unlock Account (+ Optional Temp Password Reset)"
    Write-Host "  7.  Disable Account & Move to Disabled OU"
    Write-Host "  8.  Show Inactive AD Users (> 6 or 12 months)"
    Write-Host "  -- Computers --" -ForegroundColor DarkCyan
    Write-Host "  9.  Move PC by Prefix (Numeric OU Explorer)"
    Write-Host "  10. Show Inactive Computers (> 6 or 12 months)"
    Write-Host "  11. Remove Computers from List (NinjaOne > 6m)"
    Write-Host "-------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Q.  Quit"
    Write-Host "=================================================" -ForegroundColor Cyan
}

do {
    Show-Menu
    $choice = (Read-Host "Select an option").Trim().ToUpper()

    # Any unhandled error used to be wiped instantly by Clear-Host on the next menu draw,
    # so an option that crashed looked like it "did nothing". Show it and pause instead.
    try {
        switch ($choice) {
            '1'  { Get-ADUserGroups }
            '2'  { Get-ADUserAttributes }
            '3'  { Compare-ADUserGroups }
            '4'  { Copy-ADUserGroups }
            '5'  { Copy-ADUserAttributes }
            '6'  { Unlock-ADUserAccount }
            '7'  { Disable-ADUserAccount }
            '8'  { Get-InactiveADUsers }
            '9'  { Move-ADComputerInteractive }
            '10' { Get-InactiveADComputers }
            '11' { Remove-InactiveComputersFromList }
            'Q'  { Write-Host "Exiting AD Quick Actions." -ForegroundColor Cyan }
            default {
                Write-Host "`nInvalid selection, try again." -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
    catch {
        Write-Host "`nUnexpected error in option ${choice}: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "At: $($_.InvocationInfo.PositionMessage)" -ForegroundColor DarkGray
        Wait-ForKeyPress
    }
} until ($choice -eq 'Q')
#endregion
