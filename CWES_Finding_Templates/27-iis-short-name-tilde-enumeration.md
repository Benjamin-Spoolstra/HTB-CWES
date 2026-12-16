# Finding: IIS Short-Name (Tilde) Enumeration


## 1. CWE
CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated information disclosure that supports later attacks rather than a direct compromise. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The IIS server at `[URL]` (`[version]`) discloses 8.3 short file names in responses to crafted requests that use the tilde character, so an attacker can enumerate the leading characters of file and directory names that are not linked anywhere. [State the detection method, e.g. shortscan.]

## 4. Impact
An attacker can recover the short names of hidden files and directories, such as backups, configuration, and admin paths, which narrows further guessing and exposes resources the application did not intend to reveal. [Record the names recovered.]

## 5. PoC (with screenshots)
*Custom to the environment. Complete during testing.*

- **Affected endpoint / parameter:** `[ ]`
- **Payload / request used:** `[ ]`
- **Prerequisites (auth, role, etc.):** `[ ]`

**Steps to reproduce**
1. `[request or action]`
2. `[payload sent / value changed]`
3. `[observed result]`

**Evidence**
- `[screenshot_01, request]`
- `[screenshot_02, response / result]`
