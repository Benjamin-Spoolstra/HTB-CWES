# Finding: GitLab Unauthenticated RCE (ExifTool class)


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable exploit of the named CVE against a version in range. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The GitLab instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID, e.g. CVE-2021-22205]`, where an uploaded image is passed to an image-processing library that mishandles crafted input, so an unauthenticated upload leads to code execution. [Confirm the exact version.]

## 4. Impact
An unauthenticated attacker can run commands as the GitLab service account, which holds access to hosted repositories, CI configuration, and stored secrets, a full compromise of the platform. [Confirm the version is in range and record the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Upgrade GitLab to a fixed version for CVE-2021-22205, which is 13.10.3, 13.9.6, or 13.8.8 or later, and update the bundled ExifTool.
- Rotate secrets held by the GitLab service account and review the host for signs of exploitation, since the flaw is unauthenticated and was exploited in the wild.
- Restrict network access to the instance where it does not need to be internet-facing.

## 7. References
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [NVD, CVE-2021-22205](https://nvd.nist.gov/vuln/detail/CVE-2021-22205)
- [GitLab security release 13.10.3](https://about.gitlab.com/releases/2021/04/14/security-release-gitlab-13-10-3-released/)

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
