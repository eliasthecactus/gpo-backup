# GpoBackup configuration. Copy this file to config.psd1 and adjust it.
# Only literal values are allowed here (no variables or commands).
@{
    # Folder for data, report and logs. Default: the folder the script is in.
    BasePath              = 'C:\GpoBackup'

    # Optional overrides (default: <BasePath>\data, \report, \logs).
    # DataPath is the Git repository. ReportPath can be a share, e.g. '\\fileserver\it$\gpo-report'.
    # DataPath   = ''
    # ReportPath = ''
    # LogPath    = ''

    # Domain and DC to read from. Empty = the domain of this computer, any DC (on a DC: itself).
    Domain                = ''
    Server                = ''

    # Only back up and report the GPOs linked to these OUs. Empty = all GPOs of the domain.
    # Each entry is a distinguished name or the path the report shows (contoso.local/Clients/Laptops).
    # IncludeSubOUs also takes GPOs linked to OUs below them. Per OU: @{ Path = '...'; IncludeSubOUs = $false }
    # GPOs that only apply through inheritance (e.g. linked at the domain root) are not included,
    # unless you add the domain itself ('DC=contoso,DC=local' with IncludeSubOUs = $false).
    Scope                 = @{
        OUs           = @()
        # OUs         = @('OU=Clients,DC=contoso,DC=local', @{ Path = 'OU=Servers,DC=contoso,DC=local'; IncludeSubOUs = $false })
        IncludeSubOUs = $true
    }

    # Native Backup-GPO backup per GPO (restorable with Restore-GPO). Only rewritten when a GPO changes.
    NativeBackup          = $true

    # Microsoft's per-GPO HTML settings report, linked from the GPO page of the report.
    HtmlSettingsReports   = $true

    # Keep log files this many days.
    LogRetentionDays      = 30

    # Keep change history entries this many days. 0 = forever (Git keeps everything anyway).
    ActivityRetentionDays = 0

    # Who made a change: reads Security events 5136/5137/5141 from the DCs.
    # Needs "Audit Directory Service Changes" (Success) on the Domain Controllers, see README.md.
    Audit                 = @{
        Enabled           = $false
        # Empty = all DCs of the domain. Reading another DC's log needs Event Log Readers rights there.
        DomainControllers = @()
    }

    # Git keeps every version of every GPO (needs Git for Windows). Without it only the latest backup is kept.
    Git                   = @{
        Enabled     = $false

        # Empty Remote = local history only in <DataPath>\.git, no Git server needed.
        # The report then lists older backups of each GPO with the commands to restore them.
        Remote      = 'https://gitea.example.local/it/gpo-backup.git'
        Branch      = 'main'
        AuthorName  = 'GPO Backup'
        AuthorEmail = 'gpo-backup@example.local'

        # HTTPS: file containing an access token of a Gitea user with write access to the repo.
        TokenFile   = 'C:\GpoBackup\secrets\gitea-token.txt'
        TokenUser   = 'gpo-backup'

        # SSH instead of HTTPS: set Remote to the ssh:// URL, clear TokenFile and point to the
        # private key of a Gitea deploy key (with write access). known_hosts is kept next to it.
        SshKeyFile  = ''

        # Empty = git.exe from PATH or C:\Program Files\Git\cmd\git.exe
        GitExe      = ''
    }

    # Mail the changes of a run (nothing is sent when nothing changed, and not on the first run).
    # Test the settings with: .\GpoBackup.ps1 -TestMail
    Mail                  = @{
        Enabled       = $false
        SmtpServer    = 'smtp.example.local'
        Port          = 25
        # STARTTLS (usually port 587). Implicit TLS on port 465 is not supported.
        UseSsl        = $false
        From          = 'GPO Backup <gpo-backup@example.local>'
        To            = @('it-admins@example.local')
        SubjectPrefix = '[GPO]'

        # Optional SMTP login. Empty UserName = no authentication (internal relay).
        UserName      = ''
        PasswordFile  = 'C:\GpoBackup\secrets\smtp-password.txt'

        # Optional link in the mail, e.g. the report on a share: 'file://fileserver/it$/gpo-report/index.html'
        ReportUrl     = ''

        # Also send a mail when a run fails.
        OnFailure     = $true
    }

    # Used by Install-GpoBackupTask.ps1.
    # IntervalHours: 1-23 = repeat every n hours, 24/48/... = every n days at StartTime.
    Schedule              = @{
        IntervalHours = 4
        StartTime     = '06:00'
    }
}
