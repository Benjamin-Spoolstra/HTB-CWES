# Finding: Joomla Administrative Code Execution


## 1. CWE
CWE-94: Improper Control of Generation of Code ('Code Injection')

## 2. CVSS 4.0
- **Base score:** 8.6 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes the attacker already holds administrator access. Set PR:N and re-score if admin access is itself unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The Joomla instance at `[URL]` (`[version]`) lets an administrator edit template PHP through the Templates interface, so PHP supplied there is saved to a file the server executes. [State the template and file edited.]

## 4. Impact
An attacker with administrator access can write a web shell into a template file and run commands as the `[web server]` account. Administrator access is often reached through default or brute-forced credentials at `/administrator`. [Record how admin access was obtained and the account.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Protect the /administrator interface with strong unique credentials and multi-factor authentication, and change any default accounts.
- Restrict template editing to trusted administrators and keep Joomla and its extensions patched.
- Run the web server account with least privilege, so a web shell written into a template gains as little as possible.

## 7. References
- [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [Joomla, Security Checklist](https://docs.joomla.org/Security_Checklist)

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
