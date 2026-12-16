# Finding: Jenkins Script Console RCE


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker holds an account with Script Console access. Set PR:N and re-score if the console is reachable unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The Jenkins instance at `[URL]` (`[version]`) exposes the Script Console to an authenticated user with the required permission, and the console runs arbitrary Groovy on the controller. [State the account used.]

## 4. Impact
An attacker who reaches the Script Console can run Groovy that executes operating-system commands on the Jenkins controller, and often on connected build agents, as the Jenkins service account. This gives control of the CI environment and any credentials it stores. [Record how console access was obtained and the account.]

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
