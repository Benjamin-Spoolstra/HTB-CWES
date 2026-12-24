# Finding: Drupal Unauthenticated Remote Code Execution


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable exploit of the named CVE against a version in range. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The Drupal instance at `[URL]` runs `[version]`, which is affected by `[CVE-ID]` (the Drupalgeddon class), where insufficient input validation in `[the Form API / a request parameter]` lets an unauthenticated request make the application execute attacker-supplied code. [Confirm the exact version.]

## 4. Impact
An unauthenticated attacker can run arbitrary code on the server and obtain a shell as the `[web server]` account, a full compromise reachable directly over the network. [Confirm the version is in range and record the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Update Drupal core to a fixed release and keep a process that tracks SA-CORE security advisories. Drupalgeddon2 (CVE-2018-7600) is fixed in 7.58, 8.3.9, 8.4.6, and 8.5.1, and Drupalgeddon3 (CVE-2018-7602) in the releases named in SA-CORE-2018-004.
- Apply the vendor patch rather than relying on a web-application-firewall rule for the request pattern, which is an interim control only.
- Run the web server account with least privilege and review the host for signs of exploitation, since these flaws are unauthenticated and were exploited widely.

## 7. References
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [NVD, CVE-2018-7600](https://nvd.nist.gov/vuln/detail/CVE-2018-7600)
- [NVD, CVE-2018-7602](https://nvd.nist.gov/vuln/detail/CVE-2018-7602)
- [NVD, CVE-2014-3704](https://nvd.nist.gov/vuln/detail/CVE-2014-3704)
- [Drupal, SA-CORE-2018-002](https://www.drupal.org/sa-core-2018-002)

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
