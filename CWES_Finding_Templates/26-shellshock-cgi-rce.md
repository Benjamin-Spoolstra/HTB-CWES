# Finding: Shellshock Unauthenticated RCE via CGI


## 1. CWE
CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable CGI endpoint backed by a vulnerable Bash. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The server at `[URL]` exposes a CGI endpoint backed by a Bash version affected by Shellshock (`[CVE-2014-6271]` and related), where crafted environment variables, set from request headers such as `User-Agent`, are evaluated as commands by the shell. [State the endpoint and the Bash version.]

## 4. Impact
An unauthenticated attacker can run commands as the `[web server]` account by sending a crafted header to the CGI endpoint, which gives a shell on the host over the network. [Confirm the endpoint is CGI-backed and record the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Patch Bash on every host that runs CGI to a version that fixes Shellshock, covering CVE-2014-6271 and the related follow-up CVEs.
- Where patching lags, disable or remove CGI scripts that invoke a shell, and move the functionality to a non-Bash interpreter.
- Run CGI handlers with least privilege so a compromise is contained.

## 7. References
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
- [NVD, CVE-2014-6271](https://nvd.nist.gov/vuln/detail/CVE-2014-6271)
- [Related: CVE-2014-7169, CVE-2014-6277, CVE-2014-6278, CVE-2014-7186, CVE-2014-7187](https://nvd.nist.gov/vuln/detail/CVE-2014-7169)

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
