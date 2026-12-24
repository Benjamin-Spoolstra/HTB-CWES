# Finding: Insecure Direct Object Reference (IDOR)


## 1. CWE
CWE-639: Authorization Bypass Through User-Controlled Key

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reading other users' records. Raise VI to High where the same gap allows modification. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
`[ENDPOINT]` selects the record to return or change using an identifier taken from the request, such as `[id / uid / doc]`, but does not confirm that the authenticated user owns or may access that record, so changing the identifier returns another user's data. [State whether identifiers are sequential or otherwise guessable, and whether the flaw affects reads, writes, or both.]

## 4. Impact
An attacker with a valid account can read records belonging to other users, and modify them where the same gap covers state-changing actions, which breaks the authorization boundary between accounts. With sequential identifiers the issue scales to enumeration of every record of that type. [Record the objects reachable and whether modification was possible.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Enforce object-level authorization on every request. Confirm server-side that the authenticated user owns or may access the referenced object, rather than trusting the identifier in the request.
- Apply the same check to state-changing actions, not only reads, since write access through an IDOR raises the impact sharply.
- Use unpredictable identifiers such as UUIDs as a second layer, while keeping the authorization check as the real control.

## 7. References
- [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
- [OWASP IDOR Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [PortSwigger, IDOR](https://portswigger.net/web-security/access-control/idor)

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
