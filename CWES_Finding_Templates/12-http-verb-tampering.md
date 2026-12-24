# Finding: HTTP Verb Tampering


## 1. CWE
CWE-650: Trusting HTTP Permission Methods on the Server Side

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated access to a method-based authorization bypass with limited impact. Adjust the impact metrics to what the reached endpoint exposes. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
Access control on `[ENDPOINT]` is applied to specific HTTP methods rather than to the resource itself, so a request that uses a method the rule does not cover reaches the protected functionality. [State which methods are blocked and which are processed, e.g. GET and POST return 403 while HEAD or PUT are honored.]

## 4. Impact
An attacker can reach data or functionality the application intends to restrict by choosing an uncovered method, bypassing the authorization check. The effect depends on what the endpoint does when reached this way, from reading protected content to invoking an action without authorization. [Record the method that bypassed the control and what it exposed.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Apply authorization to the resource and the action, not to named HTTP methods, so an uncovered method cannot slip past the rule.
- Deny by default and allow only the methods each endpoint needs, returning 405 for the rest.
- Review the web server and framework authorization rules for method-scoped allow or deny entries, which are the usual source of this gap.

## 7. References
- [CWE-650](https://cwe.mitre.org/data/definitions/650.html)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP, Testing for HTTP Verb Tampering](https://owasp.org/www-project-web-security-testing-guide/)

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
