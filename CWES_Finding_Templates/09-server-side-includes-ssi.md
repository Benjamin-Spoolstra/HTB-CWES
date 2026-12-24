# Finding: Server-Side Includes (SSI) Injection


## 1. CWE
CWE-97: Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reaching an SSI-processed page with the exec directive enabled. Set PR:N if unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
Pages served from `[PATH]` are processed for Server-Side Includes, and user input that reaches those pages is evaluated as SSI directives rather than displayed as text, so an injected directive runs when the server renders the page. [State where the input is stored or reflected into an `.shtml`/`.stm` page.]

## 4. Impact
An attacker can run directives that disclose server environment variables and, through the `exec` directive, run operating-system commands as the `[web server]` account, which means full compromise of the server. [Record whether `exec` is enabled and the account used.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Disable SSI on content that can carry user input, and in particular turn off the exec directive, for example with IncludesNOEXEC in Apache.
- Do not serve user-influenced content from SSI-parsed extensions such as .shtml, .shtm, and .stm.
- Encode user input before it is written into any page the server parses for includes.

## 7. References
- [CWE-97](https://cwe.mitre.org/data/definitions/97.html)
- [Apache mod_include documentation](https://httpd.apache.org/docs/current/mod/mod_include.html)
- [OWASP, Testing for SSI Injection](https://owasp.org/www-project-web-security-testing-guide/)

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
