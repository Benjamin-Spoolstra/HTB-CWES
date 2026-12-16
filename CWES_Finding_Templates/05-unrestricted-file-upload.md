# Finding: Unrestricted File Upload


## 1. CWE
CWE-434: Unrestricted Upload of File with Dangerous Type

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user who can upload a file and reach it for execution. Set PR:N if upload is unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The upload feature at `[ENDPOINT]` accepts files without validating their type well enough to stop server-side code from being stored where `[APPLICATION]` will execute it. [State the validation present and how it was bypassed: extension allow/deny list, Content-Type check, or magic-byte check.] Requesting the stored file then runs its contents on the server.

## 4. Impact
An attacker can upload a web shell and run commands as the `[web server]` account, the same server compromise as direct command execution. Where the upload directory is not directly reachable, the file still executes when combined with a local file inclusion. [Record the upload path, the account, and whether execution was confirmed.]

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
