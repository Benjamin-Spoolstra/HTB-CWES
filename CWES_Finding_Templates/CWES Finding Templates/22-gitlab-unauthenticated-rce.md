# Finding: GitLab Unauthenticated RCE (ExifTool class)


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable exploit of the named CVE against a version in range. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The GitLab instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID, e.g. CVE-2021-22205]`, where an uploaded image is passed to an image-processing library that mishandles crafted input, so an unauthenticated upload leads to code execution. [Confirm the exact version.]

## 4. Impact
An unauthenticated attacker can run commands as the GitLab service account, which holds access to hosted repositories, CI configuration, and stored secrets, a full compromise of the platform. [Confirm the version is in range and record the account.]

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
