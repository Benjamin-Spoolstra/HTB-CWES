# Finding: Unrestricted File Upload


## 1. CWE
CWE-434: Unrestricted Upload of File with Dangerous Type

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user who can upload a file and reach it for execution. Set PR:N if upload is unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The upload feature at `[ENDPOINT]` accepts files without validating their type well enough to stop server-side code from being stored where `[APPLICATION]` will execute it. [State the validation present and how it was bypassed: extension allow/deny list, Content-Type check, or magic-byte check.] Requesting the stored file then runs its contents on the server.

## 4. Impact
An attacker can upload a web shell and run commands as the `[web server]` account, the same server compromise as direct command execution. Where the upload directory is not directly reachable, the file still executes when combined with a local file inclusion. [Record the upload path, the account, and whether execution was confirmed.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Validate uploads on extension allowlist, verified content type, and magic bytes together, and reject anything that does not match an expected format.
- Store uploads outside the web root, or in a location configured never to execute scripts, and serve them through a handler rather than a direct path.
- Rename uploaded files to server-generated names, so an attacker-chosen extension cannot reach the code that executes it.

## 7. References
- [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [PortSwigger, File upload vulnerabilities](https://portswigger.net/web-security/file-upload)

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
