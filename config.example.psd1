# Sample settings for AD-QuickActions.ps1. Every value here is fake.
#
# Copy this file to config.psd1 (same folder as the script) and edit it.
# config.psd1 is listed in .gitignore so your real values are not committed.
#
# - This is a PowerShell data file: use literal values only (no Join-Path,
#   no $env: variables).
# - Delete a line, or set a text value to "", to keep the script's default.
# - A misspelled setting name stops the script with an error.
@{
    # OU used by options 9 (explorer start point) and 10 (search base).
    # Must be an OU, not a container such as CN=Computers. "" = auto-discover.
    ComputersOU          = "OU=Computers_OU,DC=example,DC=local"

    # OU that option 7 moves disabled accounts into. "" = auto-discover.
    DisabledUsersOU      = "OU=Terminated,DC=example,DC=local"

    # File offered as the default input for option 11 (.csv or .txt).
    # Default: devices.csv on the current user's Desktop.
    DeviceListPath       = "C:\Example\ADQuickActions\devices.csv"

    # Folder for CSV reports and the deletion audit log. It must already exist.
    # Default: the current user's Desktop.
    ExportDirectory      = "C:\Example\ADQuickActions\exports"

    # Option 11 never deletes computers whose "department" is in this list.
    # Department = the second-level OU name in the computer's canonical path
    # (example.local/Computers_OU/<Department>/PC). This list REPLACES the
    # default. Keep "No Department OU": it is the script's own label for
    # computers that have no second-level OU.
    ExcludeDepartments   = @(
        "IT",
        "Finance",
        "Presentation Devices",
        "No Department OU"
    )

    # Option 11 skips computers that logged on (or, if they never have, were
    # created) within this many days. AD's LastLogonDate can lag by about two
    # weeks, so do not set this very low.
    RecentLogonGuardDays = 60
}
