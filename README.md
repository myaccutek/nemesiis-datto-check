# nemesiis-datto-check

A Datto RMM component that checks Windows servers for **NemesIIS (CVE-2026-142748)**:
whether the host runs ASP.NET on .NET Framework (System.Web) under IIS, and
whether every copy of `System.Web.dll` is at or above the fixed build from the
December 2026 .NET Framework security update. It also checks that the Windows
build has the December 10, 2026 out-of-band fix for **CVE-2026-105519** (IIS).
Those builds, hotpatch builds included, also cover **iis2bleed** (CVE-2026-145705). Both updates are required; neither includes the other.

Source of the .NET fixed builds and verdict codes 0 to 4: the NemesIIS advisory,
<https://nemesiis.org/#check> (8 Dec 2026). This component is written from
scratch. **Do not download or run third-party "NemesIIS" scripts or
proof-of-concept repos.** Fake PoC repos carrying malware are circulating.

## What it checks

- **Scope.** IIS (`W3SVC`) with at least one app pool running managed code
  (v2.0 or v4.0), Exchange 2013+ or SharePoint 2016/2019/SE. ASP.NET Core and
  .NET 5+ are not affected. An IIS host whose pools are all "No Managed Code"
  is not checked for .NET, but its Windows build still has to pass (iis2bleed).
  - A pool without `managedRuntimeVersion` inherits `applicationPoolDefaults`.
    If that is not set either, the IIS default applies: No Managed Code on
    IIS 8.0 and later, v2.0 on IIS 7.x. If the IIS version can't be read, the
    pool is counted as managed.
  - With IIS shared configuration (`redirection.config` enabled), the
    `applicationHost.config` on the shared path is read when that path is
    on a local drive. A network path (UNC, `//server/share` or a mapped network
    drive) is not read, because a network read as SYSTEM
    can stall the job: IIS is treated as in scope with the note "shared
    configuration on a network path; not read". If a local shared file can't
    be read, IIS is also treated as in scope and the diagnostic says why.
- **Every `System.Web.dll`** in `Framework` and `Framework64` (`v4.0.30319`
  and `v2.0.50727`) and in both GACs (`Microsoft.NET\assembly` and
  `Windows\assembly`, 32- and 64-bit). Each file version is mapped to its .NET
  family and compared with that family's fixed build for this OS:

  | Family | Fixed build |
  | --- | --- |
  | 4.8.1 | 4.8.9366.0 (Windows 11 26H2: 4.8.10011.0) |
  | 4.8 | 4.8.4813.0 |
  | 4.6.2 to 4.7.2 | 4.7.4152.0 |
  | 3.5 (2.0.50727.x) | .9192; .9077 on Server 2019 / Win10 1809; .8990 on Server 2016 / Win10 1607 |
  | 4.5.2 and older (4.0.30319.x) | no fix: install .NET 4.8/4.8.1 |

  If a folder can't be read, the scan is incomplete. Without a vulnerable copy
  in the rest, the verdict is then `UNKNOWN`, not `PATCHED`.
- **Windows build** (`CurrentBuild.UBR`) for CVE-2026-105519:

  | OS | Minimum build | KB | Microsoft KB page |
  | --- | --- | --- | --- |
  | Server 2016 / Windows 10 1607 | 10.0.14393.9784 | KB5143581 | verified |
  | Server 2019 / Windows 10 1809 | 10.0.17763.9625 | KB5143582 | verified |
  | Windows 10 21H2 / 22H2 | 10.0.19044.7943 / 10.0.19045.7943 | KB5143583 | verified |
  | Server 2022 | 10.0.20348.6019 | KB5143584 | verified |
  | Server 2025, standard | 10.0.26100.34034 | KB5143580 | verified |
  | Server 2025, hotpatch track | 10.0.26100.33922 | KB5143588 (later: KB5143994) | verified |
  | Windows 11 24H2 | 10.0.26100.10251 | KB5143579 | verified |
  | Windows 11 25H2 / 26H2 | 10.0.26200.10251 / 10.0.26300.10251 | KB5143579 | verified |
  | Windows 11 24H2 / 25H2 / 26H2, hotpatch track | revision 10187 on 26100, 26200 and 26300 | KB5143587 | verified |
  | Windows 11 26H1 | 10.0.28000.3782 | KB5143578 | verified |

  Verified on 2026-12-16. Any other Windows version (for example Windows 11
  23H2) reports `UNVERIFIED` when .NET is patched.

  - **Hotpatch track.** Hotpatched hosts have their own, lower build numbers.
    These are not general minimums: an unpatched standard Server 2025 can be at
    34029, above the hotpatch build. The hotpatch minimum counts only when both
    are true, otherwise the standard minimum applies:
    1. The host is enrolled in hotpatching, by a signal Microsoft documents:
       - Server: [Datacenter: Azure Edition](https://learn.microsoft.com/windows-server/get-started/enable-hotpatch-azure-arc-enabled-servers),
         where hotpatch is on by default
         ([`OperatingSystemSKU` 407](https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem)).
       - Windows 11: [`AllowRebootlessUpdates` is 1](https://learn.microsoft.com/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates),
         read from `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update`
         ([where update policies are stored](https://techcommunity.microsoft.com/blog/intunecustomersuccess/troubleshooting-windows-feature-updates-in-microsoft-intune/4401828)).
    2. The running build is an installed hotpatch: a
       `Package_for_HotpatchFix_<UBR>` package in the component store, or
       `Get-HotFix` lists the KB the fix table has for exactly that UBR.
  - **Hotpatches and iis2bleed.** Microsoft confirms the hotpatch minimums include
    the iis2bleed fix. The
    [MSRC entry for CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
    lists these hotpatches as fixes, and the later ones say they include them:
    - Server 2025: KB5134633 (26100.33917), included in
      [KB5143588](https://support.microsoft.com/help/5143588).
    - Windows 11 24H2, 25H2 and 26H2: KB5135659 (revision 10185), included in
      [KB5143587](https://support.microsoft.com/help/5143587).
  - **Arc-enrolled Server 2025 Standard/Datacenter** is held to the standard
    minimum even when it is hotpatched, because Microsoft documents its
    enrollment status only in Azure. Such a server reports as vulnerable until
    it installs a standard update at or above 34034; a note says why.
  - Server 2025 and Windows 11 24H2 are both build 26100. `InstallationType`
    tells them apart; if it can't be read the build is `UNVERIFIED`.
- **Pending restart.** Running `w3wp.exe` processes keep the old DLL loaded.
  For each worker the check looks at the `System.Web.dll` and
  `System.Web.ni.dll` it has loaded. The worker is stale if a loaded copy is
  below the fixed build, or if the file was installed after the worker
  started. A loaded copy whose version or install time can't be read (or that
  lies outside the Windows folder, which is not read) also counts as stale. A worker that
  hasn't loaded System.Web yet is not stale. If a
  worker's modules can't be read (for example a 32-bit worker), the check
  compares its start time with the install time (`CreationTime`) of the newest
  `System.Web.dll`. `LastWriteTime` is not used, because it is the build date,
  which comes before the release. The diagnostic names the method used for
  each worker. With no Windows reboot pending the verdict is
  `PATCHED_PENDING_RESTART`; with one pending it is `PENDING_REBOOT`.
- **Staged update.** `PENDING_REBOOT` means a fix is missing from the running
  system and a restart is outstanding:
  - Windows build too low: only the Component Based Servicing and Windows
    Update reboot flags count. With only a `PendingFileRenameOperations` entry
    the verdict is `VULNERABLE_UNPATCHED`, and the flag is still listed.
  - `System.Web.dll` too low on disk: the Component Based Servicing or Windows
    Update flag counts, or a pending rename that replaces every old copy. An
    unrelated pending rename does not.

  A pending-reboot flag does not prove which update is waiting. Run the check
  again after the restart. If everything is already at the fixed builds, a
  pending reboot is only listed and the verdict stays `PATCHED`.
- **Which KB to install**, by OS and installed .NET family.

The script is read-only. The only thing it writes is the optional Datto UDF
(`Custom<N>` under `HKLM\SOFTWARE\CentraStage`).
A full run takes a second or two.

### What it can't tell you

It reports patch state only. **It cannot tell whether a host was exploited
before it was patched.** On internet-facing IIS, Exchange and SharePoint hosts,
hunt the IIS logs (`%SystemDrive%\inetpub\logs\LogFiles`) and HTTPERR logs
(`%windir%\System32\LogFiles\HTTPERR`) for activity from before the patch date,
and escalate anything suspicious.

## Verdicts

The first matching rule wins.

| # | Verdict | Detailed code | Datto exit | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `OS_BUILD_BEHIND_NO_ASPNET` | 8 | 1 | IIS is installed without ASP.NET app pools, and the Windows build is below the minimum. iis2bleed memory disclosure risk, lower priority. Install the latest cumulative update and restart. |
| 2 | `NOT_AFFECTED_PLATFORM` | 0 | 0 | No System.Web workload and, if IIS is installed, a Windows build at or above the minimum. Any unpatched DLLs are still noted. |
| 3 | `UNPATCHABLE_NO_VENDOR_FIX` | 7 | 1 (0 if `AlertOnNoFix` is false) | Server 2012/2012 R2 or older with IIS and ASP.NET. No fix published: retire, isolate, or remove IIS. |
| 4 | `NO_FIX_AVAILABLE_REVIEW` | 2 | 1 (0 if `AlertOnNoFix` is false) | Same OS, but IIS with ASP.NET could not be confirmed (no managed app pool, config not readable, or only Exchange or SharePoint detected). |
| 5 | `PENDING_REBOOT` | 5 | 1 | A fix is staged but not active. Restart Windows, not just IIS. |
| 6 | `VULNERABLE_UNPATCHED` | 1 | 1 | A `System.Web.dll` or the Windows build is below the fixed build. |
| 7 | `UNKNOWN` | 3 | 1 | The scan was incomplete, no `System.Web.dll` was found, a version or the Windows build could not be read, or the check failed. Also for IIS without ASP.NET when the Windows build could not be read. |
| 8 | `PATCHED_PENDING_RESTART` | 4 | 1 | Patched on disk and no Windows reboot pending, but a `w3wp.exe` still has the old DLL loaded. Restart. |
| 9 | `UNVERIFIED` | 6 | 1 | .NET is patched, or IIS has no ASP.NET, but the fix table has no confirmed minimum build for this Windows version. |
| 10 | `PATCHED` | 0 | 0 | Every `System.Web.dll` and the Windows build are at or above the fixed builds. |

Never renumber or reuse a code: Datto filters and past records depend on them.
If a filter reads the UDF, add the verdicts with codes 5 to 8 to it.

Datto treats exit code 1 as an alert. Outside Datto, run with
`-DetailedExitCode` to get the detailed code instead; it takes precedence over
`FailOnAlert`. With `FailOnAlert` set to false the script exits 0 for every
verdict, including UNKNOWN; STATUS still shows the real verdict. Never use
`FailOnAlert` false on a monitor.

### Fix table

Every fixed build and KB is data in one table, held in two identical copies:
[src/nemesiis-fixtable.json](src/nemesiis-fixtable.json) and
`Get-NemBuiltInTableJson` in the script. To update it:

1. Edit the JSON and set `TableVersion` to today's date.
2. Paste the same JSON into `Get-NemBuiltInTableJson`. A test fails if they differ.
3. Publish the JSON at `NemesIISConfigUrl`, or update the Datto component.

`MinimumUbr: null` means "not confirmed" and reports `UNVERIFIED`. Use
`<build>-server` and `<build>-client` keys when servers and clients share a build
number, as with 26100.

**What a downloaded table can do.** It can only raise the minimum builds, name
additional KBs, and change the texts of keys the built-in table already has. It
can never lower a minimum, remove or add an entry, or change which .NET family a
KB applies to. Hotpatch KBs count as proof that a hotpatch is installed, so they
must match the built-in table exactly. A new Windows version, a new key or a lower minimum needs an
update of the script in the component.

- Keys that the built-in table does not have are ignored and listed in the
  diagnostic.
- The whole download is rejected, and the built-in table used, if a built-in key
  is missing, a minimum is lower, `TableVersion` is older, a built-in KB number
  is no longer named, a hotpatch KB differs, a value has the wrong type, a text is longer than 200
  characters or not printable ASCII, the file is larger than 64 KB, or it has
  more than 1000 entries. The diagnostic says why.
- To name a newer KB, keep the old one: `"KB5143584 or KB1234567"`.

### .NET KBs by OS

From the MSRC December 2026 security update data (CVRF). The KB is picked by
the installed .NET family.

| OS (build) | .NET installed | KB |
| --- | --- | --- |
| Server 2025, Windows 11 24H2/25H2 (26100/26200) | 3.5 + 4.8.1 | KB5137282 |
| Windows 11 26H2 (26300) | 3.5 + 4.8.1 | KB5137299 |
| Windows 11 26H1 (28000) | 4.8.1 / 3.5 | KB5137297 (4.8.1); KB5138063 (3.5) |
| Windows 11 23H2 (22631) | 3.5 + 4.8.1 | KB5137286 (listed by MSRC; Microsoft's KB page may not be updated yet) |
| Server 2022 (20348) | 3.5 + 4.8.1 / 3.5 + 4.8 | KB5137284 / KB5137287 |
| Windows 10 21H2/22H2 (19044/19045) | 3.5 + 4.8.1 / 3.5 + 4.8 | KB5137285 / KB5137288 |
| Server 2019, Windows 10 1809 (17763) | 3.5 + 4.8 / 3.5 + 4.6.2 to 4.7.2 | KB5137289 / KB5137290 |
| Server 2016, Windows 10 1607 (14393) | 4.8; 3.5 and 4.6.2 to 4.7.2 | KB5137295 (4.8); KB5134786 (3.5 and 4.6.2 to 4.7.2). A 4.8 host with 3.5 enabled needs both. |
| Server 2012 / 2012 R2 | | No fix published |

Any other OS has no KB listed; the diagnostic points to Windows Update.
Restart after installing.

## Output

```text
<-Start Result->
STATUS=VULNERABLE_UNPATCHED - 2 of 4 System.Web.dll below the fixed build; install and restart: December 2026 KB5137287 or any later cumulative update for .NET Framework 3.5 + 4.8
<-End Result->
<-Start Diagnostic->
Host          : ...
OS            : ...
Fix table: built-in 2026-12-17
IIS (W3SVC)   : Running (IIS 10)
IIS config    : local
App pools     : 3 total, 2 managed (v2.0/v4.0)
...
System.Web.dll: 4 found
  [VULNERABLE] C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll 4.8.4700.0 (family 4.8, fixed 4.8.4813.0, ...)
...
CVE-2026-105519 / OS build: [PATCHED] current 10.0.20348.6019, required 10.0.20348.6019 or later, December 2026 KB5143584 or any later cumulative update for Windows Server 2022
  iis2bleed (CVE-2026-145705): covered by the same build (fixed in 10.0.20348.6016)
w3wp.exe      : 2 running; checked by loaded modules
  - PID 4120: System.Web.dll 4.8.4700.0 loaded, below the fixed build [loaded modules]
  - PID 5236: System.Web not loaded [loaded modules]
KB to install : December 2026 KB5137287 or any later cumulative update for .NET Framework 3.5 + 4.8
OS KB install : None needed
Verdict       : VULNERABLE_UNPATCHED (detailed code 1)
Note          : UDF 25: 64-bit written+verified, 32-bit no CentraStage key
...
<-End Diagnostic->
```

## Component variables

Datto passes every variable as a string. The script trims surrounding
whitespace and quotes before reading them.

| Name | Type | Default | Purpose |
| --- | --- | --- | --- |
| `UDFNumber` | String | blank | 1 to 300. Writes `<VERDICT> \| <reason> \| <yyyy-MM-dd>` (max 255 characters) to UDF *N*: value `Custom<N>` under `HKLM\SOFTWARE\CentraStage`, in both the 64-bit and the 32-bit registry view wherever that key exists. Each write is read back, and the diagnostic reports each view as `written+verified` or `FAILED: <reason>`. Blank skips the write; an invalid value is reported but not echoed. |
| `AlertOnNoFix` | Boolean | true | When false, Server 2012/2012 R2 (codes 2 and 7) does not raise a Datto alert. The UDF is still written. |
| `FailOnAlert` | Boolean | true | When false, STATUS and the verdict stay the same but the job never ends as failed. `-DetailedExitCode` takes precedence. The UDF is written either way, so leave it true unless you specifically want jobs to always report success. FailOnAlert=false forces exit 0 for every verdict including UNKNOWN and must never be used on a monitor. |
| `NemesIISConfigUrl` | String | blank | `https://` URL of a JSON fix table. 15 seconds for the whole download, 64 KB at most, redirects not followed. On any problem the built-in table is used and the diagnostic says so. |
| `GITHUB_PAT` | Datto variable | none | Optional. Not needed for a public repo. Otherwise use a fine-grained token with read-only **Contents** access to that one repo and an expiry date: every server that runs the component receives it. Sent only to `api.github.com` and `raw.githubusercontent.com`, never printed. For a private repo use `https://api.github.com/repos/<owner>/<repo>/contents/<path>`. |

The UDF is written as soon as the verdict is known, before the diagnostic block
is built, so a later error cannot skip it.

## Deploying to Datto

The only source of the component script is `src/NemesIIS-Check.ps1` on `main`.
Don't copy it from any other folder or repo. To put it on the clipboard for the
Datto component editor, first set `$repo` to your clone:

```powershell
$repo = "<path to your nemesiis-datto-check clone>"
```

- Production:

  ```powershell
  git -C $repo show main:src/NemesIIS-Check.ps1 | Set-Clipboard
  ```

- Testing a build that is not merged yet:

  ```powershell
  git -C $repo show dev:src/NemesIIS-Check.ps1 | Set-Clipboard
  ```

A current build prints a `Fix table:` line in its diagnostic output (see
[Output](#output)). A deployed script without that line is an old version:
replace it.

## Datto RMM setup

The component's category decides where you can use it. **Scripts** components
appear in Quick Job and scheduled jobs. **Monitors** components appear only as
a Component monitor in a monitoring policy, not in Quick Job.

### 1. Create the Scripts component (Quick Job and scheduled jobs)

1. In Datto RMM, go to **Automation > Components** and click **Create Component**.
2. Set the **Category** to **Scripts**.
3. Name it (for example `NemesIIS Check (CVE-2026-142748)`) and add a description.
4. Set **Script** to **PowerShell** and paste the contents of
   [src/NemesIIS-Check.ps1](src/NemesIIS-Check.ps1).
5. Under **Variables**, add:
   - `UDFNumber`, type **String**, default blank.
   - `AlertOnNoFix`, type **Boolean**, default **True**.
   - `FailOnAlert`, type **Boolean**, default **True**.
   - `NemesIISConfigUrl`, type **String**, default blank (optional).
6. Click **Save**.

Leave `UDFNumber` blank in the component and set it on each job or monitor
that should write a UDF. A blank value skips the write.

UDFs are written and uploaded whether the job passes or fails, so leave
`FailOnAlert` at **True**; vulnerable servers then show as failed jobs and
trigger notify-on-fail. Use `FailOnAlert` **False** only if you specifically
want jobs to always report success.

The script relaunches itself in 64-bit PowerShell if Datto starts it as 32-bit,
so it reads the real `System32\inetsrv` and registry rather than the WOW64 views.

### 2. Optional: a Monitors copy for ongoing monitoring

1. In **Automation > Components**, use **Copy** on the Scripts component.
2. Set the copy's **Category** to **Monitors** and save it.
3. In a monitoring policy, add a monitor of type **Component** and pick the
   copy. Leave `FailOnAlert` at **True** so the monitor alerts.
4. Push the policy again after any edit to the component, so devices run the
   new version.

### Troubleshooting

- **Component not showing in Quick Job?** Its category is Monitors; change it
  to Scripts.

### Test before a fleet rollout

Before targeting all servers:

1. Run it as a quick job on **one server you know is patched** (December 2026
   .NET and Windows updates installed and restarted). Expect `PATCHED`, exit 0.
2. Run it on **one server you know is unpatched**. Expect
   `VULNERABLE_UNPATCHED`, exit 1, and the correct KB in the diagnostic.
3. Check the StdOut of both jobs: every `System.Web.dll` and the app pool list
   should look right for those servers.
4. Then roll it out to a site, and after that to the whole fleet.

## Requirements

- Windows PowerShell 4.0 or 5.1, run as SYSTEM (the Datto default).
- Windows Server 2012 R2 or later, or Windows 10/11.

## Development

```powershell
# Tests (Pester 5) - pure logic only, no IIS needed
Invoke-Pester -Path ./tests

# Analyzer - src is checked against PS 4.0 and 5.1 compatibility profiles
Invoke-ScriptAnalyzer -Path ./src -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-ScriptAnalyzer -Path ./tests -Recurse

# Run the check locally (standalone exit codes)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\NemesIIS-Check.ps1 -DetailedExitCode
```

The GitHub Actions workflow runs PSScriptAnalyzer and Pester (PowerShell 7 and
Windows PowerShell 5.1) on `windows-latest` for every push to `main` and every pull request.

## Contributing

Issues and pull requests are welcome. Keep the script compatible with Windows
PowerShell 4.0 and 5.1, and make sure Pester and PSScriptAnalyzer pass before
opening a pull request. Use synthetic data only: never include credentials,
hostnames, IP addresses, or output captured from real machines in issues,
pull requests or test fixtures. To report a security problem, see
[SECURITY.md](SECURITY.md) instead of opening a public issue.
