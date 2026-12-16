# Finding: LDAP Injection


## 1. CWE
CWE-90: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')

## 2. CVSS 4.0
- **Base score:** 8.8 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable injection point in an LDAP query. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The `[PARAMETER]` value at `[ENDPOINT]` is placed into an LDAP search or bind filter without escaping LDAP special characters, so input containing filter syntax changes the meaning of the query the directory evaluates. [State the operation (search or bind) and the filter structure where known.]

## 4. Impact
An attacker can alter the filter to bypass authentication where the query backs a login, and to return directory entries and attributes that should not be visible, which can include user accounts and credentials. [Record whether authentication bypass or data disclosure was achieved and which attributes were exposed.]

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
