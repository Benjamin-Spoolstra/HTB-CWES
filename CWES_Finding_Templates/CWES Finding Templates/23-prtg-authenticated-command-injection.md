# Finding: PRTG Network Monitor Authenticated Command Injection


## 1. CWE
CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker already holds administrator access, often reached through default credentials, which should be reported separately. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The PRTG Network Monitor instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID, e.g. CVE-2018-9276]`, where a notification setting passes an authenticated administrator's input into a system command without neutralization. [Confirm the version.]

## 4. Impact
An authenticated administrator can inject commands that run as the PRTG service account, typically a high-privilege Windows account, compromising the host. [Record how admin access was obtained and the account.]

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
