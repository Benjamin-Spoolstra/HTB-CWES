# Finding: Server-Side Template Injection (SSTI)


## 1. CWE
CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reaching a template that evaluates input and allows code execution. Set PR:N if unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
Input from `[PARAMETER]` is concatenated into a server-side template that is then evaluated, so the input is parsed as template code by `[ENGINE, e.g. Jinja2, Twig, Freemarker]` instead of being inserted as data. A simple expression such as an arithmetic test confirms evaluation, after which the engine's object model is reachable from the payload. [State the engine and the confirming expression.]

## 4. Impact
An attacker can read the template context and server-side variables, and in most engines reach the underlying runtime to run arbitrary code on the host. That is server compromise equivalent to command injection. [Record the engine, the confirmed expression, and whether code execution was reached.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Keep user input out of template source. Pass it only as rendering data through the engine's variable interface, never concatenated into the template string.
- Where users must supply templates, use a sandboxed or logic-less engine and remove reach to the runtime's object model.
- Patch the template engine to a current release, since sandbox escapes are a recurring class of fix.

## 7. References
- [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html)
- [CWE-94, Code Injection](https://cwe.mitre.org/data/definitions/94.html)
- [PortSwigger, Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)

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
