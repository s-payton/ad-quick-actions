# AD Quick Actions

A menu-driven PowerShell script for everyday Active Directory work: checking users and groups, copying access during onboarding, unlocking and offboarding accounts, finding stale objects, moving computers between OUs, and bulk-removing dead computer accounts.

It is shared as a portfolio piece. Configure it and test it in a lab before pointing it at a domain you care about.

## Why I built it

I kept doing the same Active Directory jobs by hand: looking up someone's groups, comparing two users, setting up a new account to match an existing one, unlocking, disabling and moving, clearing out old computer objects. I wanted them behind one menu, with a preview of what was about to change before it changed. The deletion path got the most guards, because a computer account and its BitLocker recovery records are not something I want to remove by mistake.

## Menu options

| # | Menu name | Function | What it does | Changes AD? |
|---|-----------|----------|--------------|-------------|
| 1 | Check AD User Groups | `Get-ADUserGroups` | Lists a user's groups with scope and category. | No |
| 2 | Check AD User Attributes | `Get-ADUserAttributes` | Shows a summary of the account and, optionally, every populated attribute. | No |
| 3 | Compare 2 AD Users Groups | `Compare-ADUserGroups` | Shows the direct groups only one of the two users has. The primary group is not compared. | No |
| 4 | Copy Groups from User 1 to User 2 | `Copy-ADUserGroups` | Adds the target to the source's direct groups it is missing. Removes nothing. | Yes |
| 5 | Copy Attributes from User 1 to User 2 | `Copy-ADUserAttributes` | Copies Title, Department, Company, Office, Description, StreetAddress, City, State, PostalCode, Manager and Country. Empty source values are not copied. | Yes |
| 6 | Unlock Account (+ Optional Temp Password Reset) | `Unlock-ADUserAccount` | Unlocks a locked account. Can set a random 14-character temporary password and require a change at next logon. | Yes |
| 7 | Disable Account & Move to Disabled OU | `Disable-ADUserAccount` | Disables the account and moves it to the disabled-users OU. Does not remove group memberships. | Yes |
| 8 | Show Inactive AD Users (> 6 or 12 months) | `Get-InactiveADUsers` | Reports users inactive for 180 or 365 days, optionally including disabled ones. CSV export optional. | No |
| 9 | Move PC by Prefix (Numeric OU Explorer) | `Move-ADComputerInteractive` | Finds computers by name prefix across the domain and moves one or all of them to an OU you browse to by number. | Yes |
| 10 | Show Inactive Computers (> 6 or 12 months) | `Get-InactiveADComputers` | Reports computers in the computers OU inactive for 180 or 365 days. CSV export optional. | No |
| 11 | Remove Computers from List (NinjaOne > 6m) | `Remove-InactiveComputersFromList` | Reads a device list and permanently deletes the matching computer accounts that pass the guards below. | **Yes, deletes** |

`Q` quits.

### Option 11 and NinjaOne

**This script does not call the NinjaOne API** and has no connection to NinjaOne. Option 11 reads a device export file (CSV or TXT) that you produce yourself.

- **The "> 6m" filter is yours.** The script does not check when NinjaOne last saw a device. Filter the export to devices offline for more than six months before you use it. The script's own age check is the AD recent-logon guard (60 days by default).
- **CSV:** the first row is a header and device names are read from the **first column**, whatever it is called.
- **TXT:** one name per line, no header.
- Fully qualified names are shortened to the host name (`EX-PC-021.example.local` becomes `EX-PC-021`).

## Previews and confirmation

Options 4, 5, 6, 7, 9 and 11 print a `[DRY RUN PREVIEW]` before changing AD.

- **Options 4, 5, 6, 7 and 9** ask `[Y/n]`. **Pressing Enter means yes.** Type `n` to cancel.
- **Option 11** requires you to type `DELETE`, in capitals. Anything else cancels.
- The password-reset question in option 6, "include disabled users" and CSV export prompts default to **no**.

**There is no `-WhatIf` support.** The script does not implement `SupportsShouldProcess` and has no dry-run-only switch. To preview without changing anything, answer `n` (or, in option 11, anything but `DELETE`). Option 11 still writes `ComputerGroups.csv` when you cancel.

## Safety guards

**Bulk deletion (option 11)**

- Domain controllers, including read-only ones (primary group 516 or 521), are never offered for deletion.
- Computers in an excluded department are filtered out.
- Computers that logged on within `RecentLogonGuardDays`, or never logged on and were created within it, are skipped.
- The eligible list is exported to `ComputerGroups.csv` and shown on screen before you are asked.
- A warning names any server operating systems in the list. It does not block them.
- Each account is looked up again by distinguished name just before deletion, and skipped if the name no longer matches.
- Only BitLocker recovery (`msFVE-RecoveryInformation`) and MSMQ (`mSMQConfiguration`) child objects are removed. A computer with any other child object is skipped.
- A timestamped audit CSV records each account as deleted, skipped or failed.

"Department" means the second-level OU in the computer's canonical name (`domain/FirstOU/Department/.../PC`). Computers without one are labelled `No Department OU`. Check that this matches your OU layout before relying on the exclusions.

**Elsewhere**

- Option 4 marks well-known privileged groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators, the Operators groups, DnsAdmins and others) with `[PRIVILEGED GROUP]`. **It does not block them: confirming adds them.**
- Options 4 and 5 refuse to run with the same account as source and target.
- Options 7 and 9 temporarily clear "protect from accidental deletion" for a move, then re-apply it.
- Option 7 does not attempt the move if disabling fails.
- Option 9 skips computers already in the target OU. It has **no domain controller exclusion**, so read the preview carefully.
- Temporary passwords come from a cryptographic random generator and avoid look-alike characters. They are shown on screen in plain text.

## Requirements

- Windows PowerShell 5.1 or later
- The `ActiveDirectory` module (RSAT: Active Directory Domain Services tools)
- A domain-joined machine, or one that can reach a domain controller
- An account with these delegated rights, for the options you use:

| Options | Rights needed |
|---------|---------------|
| 1, 2, 3, 8, 10 | Read access to users, groups and computers |
| 4 | Modify membership of the groups being added |
| 5 | Write the copied attributes on the target user |
| 6 | Unlock accounts, reset passwords, and write `pwdLastSet` |
| 7 | Disable users, move them between the two OUs, and change deletion protection |
| 9 | Move computer objects between OUs and change deletion protection |
| 11 | Delete computer objects and their BitLocker recovery and MSMQ child objects |

Use delegated rights scoped to the relevant OUs rather than Domain Admin.

## Configuration

1. Copy `config.example.psd1` to `config.psd1` in the same folder as the script.
2. Edit the values:

   | Setting | Default |
   |---------|---------|
   | `ComputersOU` | blank (auto-discover) |
   | `DisabledUsersOU` | blank (auto-discover) |
   | `DeviceListPath` | `devices.csv` on your Desktop |
   | `ExportDirectory` | your Desktop |
   | `ExcludeDepartments` | **example values**: IT, Finance, Presentation Devices, No Department OU |
   | `RecentLogonGuardDays` | 60 |

3. Run it:

   ```powershell
   .\AD-QuickActions.ps1
   ```

**Set `ExcludeDepartments` before using option 11.** The defaults are examples and will not protect your departments.

Auto-discovery looks for an OU or container named `Computers_OU` (computers) or `Terminated` (disabled users) at the domain root, then for OUs matching `*Computer*` or `*Terminated*`. For computers it can fall back to the default Computers container. If a configured OU cannot be found, the script warns and auto-discovers instead, so check the target shown in the preview.

## Samples

[`samples/`](samples/) has illustrative console transcripts with fictional names. They were written from the script's output statements, not captured from a live domain, so table spacing may differ.

## SECURITY

No real domain, host, user or credential is included. Names such as `example.local` and `EX-PC-021` are fictional. Keep your `config.psd1`, device lists and exported CSVs out of source control: they describe your directory. `.gitignore` covers the usual file names.
