# Finding: Broken Authentication


## 1. CWE
CWE-287: Improper Authentication

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated access that results in authentication as another user. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The authentication mechanism at `[ENDPOINT]` can be satisfied without valid credentials because of `[the specific flaw: a logic error in the verification step, a guessable or non-expiring token, a flawed reset or multi-factor flow, or predictable session identifiers]`. [State the exact step that fails and how it is reached.]

## 4. Impact
An attacker can authenticate as another user, including an administrator, without knowing their password, which gives full access to that account's data and functionality. Where the flaw is in a reset or multi-factor step, it allows takeover of arbitrary accounts. [Record which accounts were reachable and the exact step exploited.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Fix the specific step that fails, whether the verification logic, token generation, the reset or multi-factor flow, or the session identifier, and re-test that step directly.
- Generate session identifiers and tokens from a cryptographically secure random source, bind them to the session, and expire them on logout and after inactivity.
- Run the full authentication check server-side on every protected request, and prefer a vetted framework's authentication over a custom flow.

## 7. References
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [PortSwigger, Authentication](https://portswigger.net/web-security/authentication)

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
