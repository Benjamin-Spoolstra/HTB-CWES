# Finding: Adobe ColdFusion Unauthenticated Upload RCE


## 1. CWE
CWE-434: Unrestricted Upload of File with Dangerous Type

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable exploit of the named CVE against a version in range. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The Adobe ColdFusion instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID, e.g. CVE-2009-2265]`, where the bundled FCKeditor file manager allows an unauthenticated upload of a file with an executable extension. [Confirm the version.]

## 4. Impact
An unauthenticated attacker can upload a CFML or JSP shell and run commands as the ColdFusion service account, compromising the host. [Confirm the version and record the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Apply the vendor patch for CVE-2009-2265 and upgrade ColdFusion to a supported version.
- Remove or restrict the bundled FCKeditor file manager, which is the unauthenticated upload point.
- Configure upload directories so they do not execute uploaded files, and run the ColdFusion service with least privilege.

## 7. References
- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [NVD, CVE-2009-2265](https://nvd.nist.gov/vuln/detail/CVE-2009-2265)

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
