# Finding: Weak Lockout / Credential Brute Force


## 1. CWE
CWE-307: Improper Restriction of Excessive Authentication Attempts

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated guessing against a login with no rate limiting. Realized impact depends on password strength and should be re-scored on a confirmed takeover. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The login at `[ENDPOINT]` does not limit the rate or number of authentication attempts and does not lock accounts after repeated failures, so an attacker can submit a large volume of username and password guesses. [State whether any lockout, rate limit, or CAPTCHA exists, and whether responses distinguish valid usernames from invalid ones.]

## 4. Impact
An attacker can run password spraying, dictionary, and credential-stuffing attacks against the login until a weak or reused password succeeds, which leads to account takeover. Response differences that reveal valid usernames make the attack faster and more targeted. [Record any accounts compromised and the response signal used to enumerate users.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Rate-limit authentication attempts per account and per source address, and add progressive delay or temporary lockout after repeated failures.
- Return the same response for valid and invalid usernames, so the login does not reveal which accounts exist.
- Add multi-factor authentication, enforce a strong password policy, and screen chosen passwords against known-breached lists to blunt credential stuffing.

## 7. References
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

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
