# Finding: LDAP Injection


## 1. CWE
CWE-90: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')

## 2. CVSS 4.0
- **Base score:** 8.8 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable injection point in an LDAP query. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The `[PARAMETER]` value at `[ENDPOINT]` is placed into an LDAP search or bind filter without escaping LDAP special characters, so input containing filter syntax changes the meaning of the query the directory evaluates. [State the operation (search or bind) and the filter structure where known.]

## 4. Impact
An attacker can alter the filter to bypass authentication where the query backs a login, and to return directory entries and attributes that should not be visible, which can include user accounts and credentials. [Record whether authentication bypass or data disclosure was achieved and which attributes were exposed.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Escape user input placed into LDAP search filters and distinguished names with the directory library's encoding routine, or use a parameterized filter API.
- Validate input against an allowlist of expected characters, since LDAP filter metacharacters are a small, known set.
- Run LDAP binds with least privilege, so an altered filter returns as little as possible.

## 7. References
- [CWE-90](https://cwe.mitre.org/data/definitions/90.html)
- [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)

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
