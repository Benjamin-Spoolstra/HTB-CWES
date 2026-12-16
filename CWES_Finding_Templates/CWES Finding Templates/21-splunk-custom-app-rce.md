# Finding: Splunk Custom App RCE


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker holds an account that can install an app. Set PR:N and re-score if app install is reachable unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The Splunk instance at `[URL]` (`[version]`) lets an authenticated user install a custom application, and a Splunk app can include a scripted input that the platform executes. [State the account used.]

## 4. Impact
An attacker who can install an app can include a scripted input that runs commands as the Splunk process account, compromising the host. In a distributed deployment the same app can be pushed to forwarders, extending execution to other hosts. [Record the account and any forwarder reach.]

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
