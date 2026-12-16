# Finding: HTTP Verb Tampering


## 1. CWE
CWE-650: Trusting HTTP Permission Methods on the Server Side

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated access to a method-based authorization bypass with limited impact. Adjust the impact metrics to what the reached endpoint exposes. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
Access control on `[ENDPOINT]` is applied to specific HTTP methods rather than to the resource itself, so a request that uses a method the rule does not cover reaches the protected functionality. [State which methods are blocked and which are processed, e.g. GET and POST return 403 while HEAD or PUT are honored.]

## 4. Impact
An attacker can reach data or functionality the application intends to restrict by choosing an uncovered method, bypassing the authorization check. The effect depends on what the endpoint does when reached this way, from reading protected content to invoking an action without authorization. [Record the method that bypassed the control and what it exposed.]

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
