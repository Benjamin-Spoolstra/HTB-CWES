# Finding: Jenkins Script Console RCE


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker holds an account with Script Console access. Set PR:N and re-score if the console is reachable unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The Jenkins instance at `[URL]` (`[version]`) exposes the Script Console to an authenticated user with the required permission, and the console runs arbitrary Groovy on the controller. [State the account used.]

## 4. Impact
An attacker who reaches the Script Console can run Groovy that executes operating-system commands on the Jenkins controller, and often on connected build agents, as the Jenkins service account. This gives control of the CI environment and any credentials it stores. [Record how console access was obtained and the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Enable authentication and a strict authorization strategy such as matrix or role-based security, and limit the Overall/RunScripts permission to trusted administrators.
- Do not expose Jenkins to untrusted networks, and keep the controller and plugins patched.
- Rotate any credentials Jenkins stored if the Script Console was reachable, since those are exposed by code execution on the controller.

## 7. References
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [Jenkins, Securing Jenkins](https://www.jenkins.io/doc/book/security/)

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
