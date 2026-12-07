# GpoBackup

**Back up every Group Policy Object, see every change, keep the history in Git.**
One PowerShell script, one config file, one scheduled task on your domain controller. No server, no database, no web app.

[![Tests](https://github.com/eliasthecactus/gpo-backup/actions/workflows/tests.yml/badge.svg)](https://github.com/eliasthecactus/gpo-backup/actions/workflows/tests.yml)
![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**[Open the example report](https://eliasthecactus.github.io/gpo-backup/)** (fictional data)

![Overview of the report](docs/images/overview.png)

## What it does

Every run (e.g. every 4 hours) the script:

- **backs up** every GPO with `Backup-GPO`, so it can be restored with `Restore-GPO`
- **shows the settings** of every GPO as a readable list (Administrative Templates, Security Settings, Advanced Audit, Preferences, Scripts, ...) and lets you **search all settings of all GPOs** at once ("which GPO sets the home page?")
- records versions, status, owner, WMI filter and permissions (including security filtering)
- **records every link** on the domain, OUs and sites: enabled or disabled, enforced, link order, blocked inheritance
- **compares** the result with the previous run and writes a change history:
  GPO created / deleted / renamed / restored, **which settings changed** (old and new value), status changed, permissions changed, WMI filter assigned,
  link added / removed / enabled / disabled / enforced, link order changed, inheritance blocked, WMI filters created / modified / deleted
- **finds out who** made a change (optional, from Security event 5136 on the DCs)
- **keeps every version** in Git, locally on the server or pushed to a Git server (Gitea, GitHub, GitLab, ...), with readable commit messages like
  `Drive Mappings: Link at contoso.local/Users/Finance disabled (by CONTOSO\luca.rossi)`
- **builds an HTML report** (`report\index.html`): a single file that works offline
- **mails the changes** to one or more people (optional, through your SMTP server), and tells them when a run fails

| GPO page: history with changed settings, all settings, links, permissions | Search all settings of all GPOs |
|---|---|
| ![GPO detail](docs/images/gpo-detail.png) | ![Settings search](docs/images/settings-search.png) ![Links](docs/images/links.png) |

The report also checks the health of your GPOs:

- AD and SYSVOL versions differ (replication problem or damaged GPO)
- GPO applies to nobody (no *Apply Group Policy* permission)
- not linked anywhere, or all links disabled
- all settings disabled, empty GPO, a disabled side that still contains settings
- links pointing to GPOs that no longer exist
- Group Policy Preferences passwords (`cpassword`), which every domain user can read and decrypt (MS14-025). The password itself is never copied into the settings list or the report.

## Read-only by design

GpoBackup **never writes to Active Directory, SYSVOL or any GPO**. It only reads:

- LDAP searches for GPO objects, links (`gPLink`, `gPOptions`), WMI filters and the list of DCs
- `Get-GPO`, `Get-GPPermission`, `Get-GPOReport`, `Backup-GPO` (reads the GPO, writes the copy to the local backup folder)
- `Get-WinEvent` on the Security log (only if auditing is enabled in the config)

It writes only to its own folders (`data`, `report`, `logs`, `state.json`) and pushes to the Git remote and sends mail to the SMTP server you configure. Restoring is always a manual step: the report shows the `Restore-GPO` command, the script never runs it.

## Requirements

- Windows Server 2016 or newer with Windows PowerShell 5.1 (started from PowerShell 7, the script restarts itself in 5.1, because the GroupPolicy module does not work fully in 7)
- The GroupPolicy module: present on every DC; on a member server install RSAT *Group Policy Management Tools*
- For the Git backup: [Git for Windows](https://git-scm.com/download/win) 2.31 or newer

## Quick start

1. Download the [latest release](https://github.com/eliasthecactus/gpo-backup/releases/latest) (or clone the repo) and copy the folder to the DC, e.g. `C:\GpoBackup`.
2. Copy `config.example.psd1` to `config.psd1` and adjust it (see below).
3. Run it once by hand in an elevated PowerShell:
   ```powershell
   cd C:\GpoBackup
   .\GpoBackup.ps1
   ```
   Then open `C:\GpoBackup\report\index.html`.
4. Register the scheduled task (runs as SYSTEM, interval from the config):
   ```powershell
   .\Install-GpoBackupTask.ps1 -RunNow
   ```
   Run the installer again after changing the schedule to update the task.

The installer restricts the script folder (and `secrets`) to SYSTEM and Administrators: the task runs as SYSTEM on a DC, so anyone who could edit the script could run code as SYSTEM.

## Configuration

Everything lives in [`config.psd1`](config.example.psd1):

| Setting | Default | Meaning |
|---|---|---|
| `BasePath` | script folder | Where `data`, `report` and `logs` are created |
| `DataPath`, `ReportPath`, `LogPath` | below `BasePath` | Optional overrides, e.g. the report on a file share |
| `Domain`, `Server` | current domain, any DC | Which domain and DC to read from |
| `Scope.OUs` | empty (all GPOs) | Only GPOs linked to these OUs, see [Only some OUs](#only-some-ous) |
| `Scope.IncludeSubOUs` | `$true` | Also GPOs linked to OUs below them (can be set per OU) |
| `NativeBackup` | `$true` | `Backup-GPO` per GPO, rewritten only when the GPO changes |
| `HtmlSettingsReports` | `$true` | Microsoft's per-GPO HTML settings report, linked from the report |
| `LogRetentionDays` | `30` | Delete older log files |
| `ActivityRetentionDays` | `0` (forever) | Trim the change history |
| `Audit.Enabled` | `$false` | Look up who made a change (see below) |
| `Audit.DomainControllers` | all DCs | Which DCs' Security logs to read |
| `Git.Enabled` | `$false` | Commit and push the `data` folder |
| `Git.Remote`, `Git.Branch` | | Repository URL (HTTPS or SSH) and branch; empty remote = local history only |
| `Git.TokenFile`, `Git.TokenUser` | | HTTPS: file with an access token and the user it belongs to |
| `Git.SshKeyFile` | | SSH: private key of a deploy key with write access |
| `Mail.Enabled` | `$false` | Mail the changes of each run |
| `Mail.SmtpServer`, `Mail.Port`, `Mail.UseSsl` | `25`, `$false` | SMTP server; `UseSsl` = STARTTLS (usually port 587) |
| `Mail.From`, `Mail.To` | | Sender and one or more recipients: `@('a@contoso.local', 'b@contoso.local')` |
| `Mail.UserName`, `Mail.PasswordFile` | | Optional SMTP login; empty user = no authentication (internal relay) |
| `Mail.SubjectPrefix` | `[GPO]` | Start of every subject, handy for mail rules |
| `Mail.ReportUrl` | | Optional link to the report in the mail |
| `Mail.OnFailure` | `$true` | Also mail when a run fails |
| `Schedule.IntervalHours` | `4` | 1 to 23 = every n hours, 24 / 48 / ... = every n days |
| `Schedule.StartTime` | `06:00` | First run of the day |

## Only some OUs

By default the script backs up every GPO of the domain. To only track the GPOs that are linked to certain OUs:

```powershell
Scope = @{
    OUs = @(
        'OU=Clients,DC=contoso,DC=local'                                       # with sub-OUs (IncludeSubOUs below)
        'contoso.local/Kiosk'                                                  # the path the report shows works too
        @{ Path = 'OU=Servers,DC=contoso,DC=local'; IncludeSubOUs = $false }   # only this OU, not the ones below
    )
    IncludeSubOUs = $true
}
```

- A GPO is in scope when it is **linked** (enabled or disabled) to one of these OUs, or below them with `IncludeSubOUs`. GPOs that only reach the OU through inheritance, for example from the domain root, are not included. Add `@{ Path = 'DC=contoso,DC=local'; IncludeSubOUs = $false }` for the GPOs linked at the domain root.
- The *Links* tab shows these OUs and every other place an in-scope GPO is linked. *WMI filters* shows only the filters these GPOs use. The report header shows the scope.
- A GPO that is unlinked from the OUs is listed as *No longer tracked*: its folder and last backup stay, but it is no longer updated. When it is linked again it is *Now tracked* again.
- When you change the scope, the next run writes one *Scope changed* entry instead of an entry for every GPO and link that came in or went out.
- An OU in the list with no GPO linked at or below it causes a warning in the log (usually a typo).

## Git backup

Git keeps **every version** of every GPO: settings, metadata and the `Backup-GPO` backup. Without Git, the data folder only holds the latest backup of each GPO, so after a bad change only the broken version is left.

**Local only (no Git server needed):** install [Git for Windows](https://git-scm.com/download/win) on the server and set `Git.Enabled = $true` with an empty `Git.Remote`. The history then stays in `data\.git` on the server and nothing leaves it. Every GPO page of the report lists the older backups with the commands to restore them (see [Restore](#restore)). Make sure the server itself is backed up, or the history is only as safe as its disk.

**With a Git server** (also a copy off the server):

1. Create an **empty** private repository, e.g. `it/gpo-backup` in your Gitea.
2. Choose how the script authenticates:
   - **HTTPS + token:** a dedicated user (e.g. `gpo-backup`) with write access to that repository only and an access token with the `write:repository` scope. Save the token in `C:\GpoBackup\secrets\gitea-token.txt`, set `Git.TokenFile` and `Git.TokenUser`.
   - **SSH + deploy key** (narrowest access): `ssh-keygen -t ed25519 -f C:\GpoBackup\secrets\id_ed25519 -N '""'`, add the public key to the repository as a deploy key **with write access**, set `Git.Remote` to the `ssh://` URL and `Git.SshKeyFile` to the private key.
3. Set `Git.Enabled = $true` and run the installer again so it locks down `secrets`.

The token only reaches Git through environment variables of the running process. It is never written to `.git\config` or the repository. A run commits only when something changed and pushes every time, so a failed push is caught up on the next run.

The repository gets a generated `README.md` with all GPOs and the latest changes, so it is readable directly in Gitea:

```
data\
  gpos\<GUID>\gpo.json     metadata, versions, status, WMI filter, links, permissions
  gpos\<GUID>\settings.json readable settings (one entry per setting, diffs nicely in Git)
  gpos\<GUID>\report.xml   full settings report (Get-GPOReport XML, without volatile parts)
  gpos\<GUID>\backup\      native Backup-GPO backup
  links.json               every linked location with links, order, enabled, enforced, blocked inheritance
  wmi-filters.json         all WMI filters with their queries
  activity.json            change history
  README.md                overview
```

Deleted GPOs keep their folder and last backup and are marked `"deleted": true`.

## Mail

Set `Mail.Enabled = $true`, the SMTP server, `From` and the recipients in `config.psd1`, then check it with:

```powershell
.\GpoBackup.ps1 -TestMail
```

After that, every run that finds changes sends one mail with all of them: what changed, the old and new value of every setting, and who did it (if auditing is on). Runs without changes send nothing, and neither does the first run. If a run fails, the recipients get a short mail with the error (turn off with `OnFailure = $false`).

![Change mail](docs/images/mail.png)

Most internal SMTP relays accept mail from servers in the network without a login. If yours needs one, set `UserName` and put the password in the file `PasswordFile` points to (in `secrets\`, which `Install-GpoBackupTask.ps1` locks down). The mail is sent from the server the task runs on, so that server must be allowed to relay.

## How settings are shown

The settings come from the `Get-GPOReport` XML that is saved anyway, so this needs no extra access. Administrative Templates (with all options of a policy), Security Settings (account policies, user rights, security options, audit, event log, restricted groups, services), Advanced Audit Policy, Scripts and all Group Policy Preferences items (drives, printers, registry, local users and groups, ..., including item-level targeting) have dedicated handling. Any other area is shown as a list of its fields, so nothing is hidden.

Each setting has a stable key, so the next run can tell exactly which settings were added, removed or changed. The history in the report and the Git commit messages show them with the old and new value:

```
Microsoft Edge Settings: Settings changed: user settings v9 -> v11, 2 settings (by CONTOSO\anna.meier)

~ [User] Administrative Templates > Microsoft Edge/Startup, home page and new tab page > Configure the new tab page URL: Enabled; New tab page URL: https://intranet.contoso.local/start -> Enabled; New tab page URL: https://portal.contoso.local
+ [User] Administrative Templates > Microsoft Edge > Block third party cookies = Enabled
```

The search tab can be linked directly: `report/index.html#settings/home page`.

## Who changed what (optional)

Without auditing, the history shows **what** changed and **when**. To also see **who**:

1. In the *Default Domain Controllers Policy*: *Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration > DS Access > Audit Directory Service Changes* = **Success**.
2. Make sure the objects have an audit entry (SACL): on `CN=Policies,CN=System,DC=...` and the domain / OUs, *Everyone*, *Success*, *Write all properties* and *Create / Delete groupPolicyContainer objects*, for this object and all descendants. Many domains have this already.
3. To read the Security log of **other** DCs, add the account the task runs as to *Event Log Readers* (for SYSTEM on a DC: the *Domain Controllers* group) and allow *Remote Event Log Management* in the firewall. Otherwise set `Audit.DomainControllers` to the local DC only.
4. Set `Audit.Enabled = $true`.

The script matches events 5136 (modified), 5137 (created) and 5141 (deleted) since the last run to the changes it found.

## Restore

Every GPO page of the report shows the command:

```powershell
Restore-GPO -Guid <GUID> -Path "C:\GpoBackup\data\gpos\<GUID>\backup"
```

This restores settings and permissions (also of a deleted GPO), not links; those are in `links.json` and the report.

**Older versions** (Git enabled, local or with a server): the GPO page lists every earlier backup under *Older versions*. Open one and run the three commands it shows on the server. They copy that version out of the Git history into `%TEMP%` and restore it; the data folder and its history stay untouched:

```powershell
git -C "C:\GpoBackup\data" archive --format=zip -o "$env:TEMP\gpo-<commit>.zip" <commit> gpos/<GUID>/backup
Expand-Archive "$env:TEMP\gpo-<commit>.zip" "$env:TEMP\gpo-<commit>" -Force
Restore-GPO -Guid <GUID> -Path "$env:TEMP\gpo-<commit>\gpos\<GUID>\backup"
```

The history of the GPO in the report shows which settings changed in which run, so you can see which version is the last good one.

A new backup only replaces the previous one once `Backup-GPO` has worked. If it fails (for example because the GPO's files in SYSVOL are damaged), the previous backup is kept and the log shows a warning.

To copy settings into another GPO or domain use `Import-GPO -BackupGpoName ... -TargetName ... -Path ...`.

## Running on a member server

Install RSAT *Group Policy Management Tools*, create a gMSA (domain users can read GPOs by default) and register the task with it:

```powershell
.\Install-GpoBackupTask.ps1 -GmsaAccount 'CONTOSO\gmsa-gpobackup$'
```

A gMSA without admin rights can only read GPOs, so it could not change them even by mistake.

## Development

```powershell
pwsh ./tests/Invoke-Tests.ps1        # parsing, settings, change detection, health checks, report, mail, Git (no domain needed)
pwsh ./tests/New-SampleReport.ps1    # rebuilds the example report in docs/index.html
```

The tests run on Windows PowerShell 5.1, PowerShell 7 on Windows and PowerShell 7 on Linux in GitHub Actions. The settings parser is tested against `Get-GPOReport` XML samples in `tests/fixtures` (Administrative Templates, Security Settings, Advanced Audit, Preferences, Scripts, Folder Redirection). The example report simulates four weeks of changes in a fictional domain and runs them through the real change detection and report code.

The parts that need a domain (LDAP, the GroupPolicy cmdlets, the event log) are not covered by the automated tests. If something does not work in your environment, or a setting is shown in a strange way, please [open an issue](https://github.com/eliasthecactus/gpo-backup/issues) with the log from `logs\`.

## Troubleshooting

- The task history shows the result: `0` = success (warnings are in the log), `1` = failed (see the log).
- All versions 0 ("Empty GPO") and empty trustees: the script ran in PowerShell 7, where the GroupPolicy module only works through a compatibility session that loses nested data. Since v1.1.2 the script restarts itself in Windows PowerShell 5.1. After such a run, delete `data`, `report` and `state.json` and run it again.
- `Mail could not be sent`: run `.\GpoBackup.ps1 -TestMail` to see the SMTP error. Common causes: the server is not allowed to relay, wrong port, or `UseSsl` on a server without STARTTLS.
- `fatal: not in a git directory` or `dubious ownership` (before v1.3.1): the data folder was created by another account, e.g. a manual run as admin and then the task as SYSTEM. Since v1.3.1 the script trusts its own data folder for every Git call.
- `git push failed`: check the token or deploy key and that the repository was created empty. Commits stay local until the push works.
- The first run takes a while: every GPO gets a settings report, an HTML report and a native backup (a few seconds each, so roughly 5 to 15 minutes for 100 GPOs). The log shows `(n/total)` per GPO. Later runs only process GPOs that changed and take seconds. Set `NativeBackup = $false` or `HtmlSettingsReports = $false` to make it faster.

## AI disclosure

This project was written with the help of an AI assistant (Claude). Review and test it in your environment before relying on it.

## License

[MIT](LICENSE)
