# Finding: Server-Side Template Injection (SSTI)


## 1. CWE
CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user reaching a template that evaluates input and allows code execution. Set PR:N if unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
Input from `[PARAMETER]` is concatenated into a server-side template that is then evaluated, so the input is parsed as template code by `[ENGINE, e.g. Jinja2, Twig, Freemarker]` instead of being inserted as data. A simple expression such as an arithmetic test confirms evaluation, after which the engine's object model is reachable from the payload. [State the engine and the confirming expression.]

## 4. Impact
An attacker can read the template context and server-side variables, and in most engines reach the underlying runtime to run arbitrary code on the host. That is server compromise equivalent to command injection. [Record the engine, the confirmed expression, and whether code execution was reached.]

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
