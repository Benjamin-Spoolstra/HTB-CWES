# Finding: WordPress Administrative Code Execution


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker already holds administrator access. Set PR:N and re-score if admin access is itself unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The WordPress instance at `[URL]` (`[version]`) lets an administrative user edit theme or plugin PHP through the built-in editor, or install a crafted plugin, so PHP the administrator supplies is written to a file the server executes. [State the exact path used, e.g. Appearance > Theme File Editor, or a known-vulnerable plugin `[PLUGIN]` / `[CVE-ID]`.]

## 4. Impact
An attacker who reaches the admin interface, whether through weak credentials, a separate vulnerability, or exposed configuration, can place a web shell and run commands as the `[web server]` account, compromising the host. [Record how admin access was obtained and the account the code runs as.]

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
