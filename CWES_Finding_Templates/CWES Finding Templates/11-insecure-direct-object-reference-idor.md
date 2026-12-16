# Finding: Insecure Direct Object Reference (IDOR)


## 1. CWE
CWE-639: Authorization Bypass Through User-Controlled Key

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reading other users' records. Raise VI to High where the same gap allows modification. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
`[ENDPOINT]` selects the record to return or change using an identifier taken from the request, such as `[id / uid / doc]`, but does not confirm that the authenticated user owns or may access that record, so changing the identifier returns another user's data. [State whether identifiers are sequential or otherwise guessable, and whether the flaw affects reads, writes, or both.]

## 4. Impact
An attacker with a valid account can read records belonging to other users, and modify them where the same gap covers state-changing actions, which breaks the authorization boundary between accounts. With sequential identifiers the issue scales to enumeration of every record of that type. [Record the objects reachable and whether modification was possible.]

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
