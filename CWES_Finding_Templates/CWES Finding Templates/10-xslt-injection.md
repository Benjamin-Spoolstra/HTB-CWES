# Finding: XSLT Injection


## 1. CWE
CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user and file-read impact. Raise to code execution and re-score where extension functions are available. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
`[APPLICATION]` applies an XSLT transformation using a stylesheet or transformation input that the client controls, and the processor is not restricted to safe functionality, so attacker-supplied XSL is executed by the transformer. [State the processor and whether extension functions such as `php:function` are available.]

## 4. Impact
An attacker can read local files and make outbound connections through the processor, and where the processor exposes extension functions, run arbitrary code on the host. Impact ranges from disclosure of server-side files to full compromise depending on the processor's configuration. [Record the processor, the files read, and whether code execution was reached.]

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
