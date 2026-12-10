# Security policy

## Scope

This policy covers the code in this repository: the
`src/NemesIIS-Check.ps1` detection script, its verdict and KB logic, and the
CI workflow. Examples of what to report:

- a wrong verdict, such as a vulnerable host reported as `PATCHED`
- a way to make the script write anywhere other than its own Datto UDF value
- output injection or other ways to forge the Datto result block

This script only detects NemesIIS (CVE-2026-142748). It does not patch
anything. Report vulnerabilities in .NET Framework or IIS themselves to
Microsoft (<https://msrc.microsoft.com>), not here.

## Reporting a vulnerability

Report privately through GitHub: open the **Security** tab of this repository
and choose **Report a vulnerability**. Do not open a public issue or pull
request for a security problem.

Please include the script version or commit, the Windows and PowerShell
versions, and the steps to reproduce. Use synthetic data only: do not send
credentials, hostnames, IP addresses or output captured from production
machines.

## What to expect

We aim to acknowledge a report within 5 business days and to keep you updated
until it is resolved. Fixes are released on the `main` branch and noted in the
advisory.
