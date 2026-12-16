# Finding: Adobe ColdFusion Unauthenticated Upload RCE


## 1. CWE
CWE-434: Unrestricted Upload of File with Dangerous Type

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable exploit of the named CVE against a version in range. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The Adobe ColdFusion instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID, e.g. CVE-2009-2265]`, where the bundled FCKeditor file manager allows an unauthenticated upload of a file with an executable extension. [Confirm the version.]

## 4. Impact
An unauthenticated attacker can upload a CFML or JSP shell and run commands as the ColdFusion service account, compromising the host. [Confirm the version and record the account.]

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
