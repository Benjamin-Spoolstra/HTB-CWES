# Finding: Weak Lockout / Credential Brute Force


## 1. CWE
CWE-307: Improper Restriction of Excessive Authentication Attempts

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated guessing against a login with no rate limiting. Realized impact depends on password strength and should be re-scored on a confirmed takeover. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The login at `[ENDPOINT]` does not limit the rate or number of authentication attempts and does not lock accounts after repeated failures, so an attacker can submit a large volume of username and password guesses. [State whether any lockout, rate limit, or CAPTCHA exists, and whether responses distinguish valid usernames from invalid ones.]

## 4. Impact
An attacker can run password spraying, dictionary, and credential-stuffing attacks against the login until a weak or reused password succeeds, which leads to account takeover. Response differences that reveal valid usernames make the attack faster and more targeted. [Record any accounts compromised and the response signal used to enumerate users.]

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
