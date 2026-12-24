# Finding: IIS Short-Name (Tilde) Enumeration


## 1. CWE
CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated information disclosure that supports later attacks rather than a direct compromise. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The IIS server at `[URL]` (`[version]`) discloses 8.3 short file names in responses to crafted requests that use the tilde character, so an attacker can enumerate the leading characters of file and directory names that are not linked anywhere. [State the detection method, e.g. shortscan.]

## 4. Impact
An attacker can recover the short names of hidden files and directories, such as backups, configuration, and admin paths, which narrows further guessing and exposes resources the application did not intend to reveal. [Record the names recovered.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Disable 8.3 short-name generation on the IIS volumes, following Microsoft's guidance, and remove existing short names where feasible.
- Protect sensitive paths with authorization rather than relying on their names being unguessable.
- Keep IIS patched.

## 7. References
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [Microsoft, disabling 8.3 name creation (fsutil 8dot3name)](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-8dot3name)

## 8. Details / PoC (with screenshots)
*Custom to the environment. Complete during testing.*

- **Payload / request used:** `[ ]`

**Steps to reproduce**
1. `[request or action]`
2. `[payload sent / value changed]`
3. `[observed result]`

**Evidence**
- `[screenshot_01, request]`
- `[screenshot_02, response / result]`
