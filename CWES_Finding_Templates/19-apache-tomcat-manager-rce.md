# Finding: Apache Tomcat Manager Deployment RCE


## 1. CWE
CWE-434: Unrestricted Upload of File with Dangerous Type

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker holds Manager credentials. For Ghostcat (CVE-2020-1938) instead, treat it as an unauthenticated AJP file-read issue and adjust the CWE and score. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The Apache Tomcat instance at `[URL]` (`[version]`) exposes the Manager application, and its credentials are `[default / weak / known]`, so an authorized request can deploy a WAR archive, which runs as application code. [State how Manager access was obtained.]

## 4. Impact
An attacker who can authenticate to the Manager can deploy a WAR that contains a JSP web shell and run commands as the Tomcat process account, compromising the host. [Record the credentials source and the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Remove or restrict the Manager application, set strong unique credentials for it, and bind it to trusted networks only.
- For Ghostcat (CVE-2020-1938), upgrade Tomcat to 9.0.31, 8.5.51, or 7.0.100 or later, and disable the AJP connector or bind it to localhost where it is not needed.
- Run the Tomcat process with least privilege so a deployed WAR shell gains as little as possible.

## 7. References
- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [NVD, CVE-2020-1938, Ghostcat](https://nvd.nist.gov/vuln/detail/CVE-2020-1938)
- [Apache Tomcat security advisories](https://tomcat.apache.org/security.html)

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
