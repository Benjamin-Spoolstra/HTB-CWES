# Finding: Server-Side Includes (SSI) Injection


## 1. CWE
CWE-97: Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reaching an SSI-processed page with the exec directive enabled. Set PR:N if unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
Pages served from `[PATH]` are processed for Server-Side Includes, and user input that reaches those pages is evaluated as SSI directives rather than displayed as text, so an injected directive runs when the server renders the page. [State where the input is stored or reflected into an `.shtml`/`.stm` page.]

## 4. Impact
An attacker can run directives that disclose server environment variables and, through the `exec` directive, run operating-system commands as the `[web server]` account, which means full compromise of the server. [Record whether `exec` is enabled and the account used.]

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
