# Finding: XML External Entity (XXE) Injection


## 1. CWE
CWE-611: Improper Restriction of XML External Entity Reference

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user, local file read, and an outbound-request capability. Set PR:N if the endpoint is unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The XML parser at `[ENDPOINT]` resolves external entities and document type definitions in submitted XML, so an attacker can declare an entity that points at a local file or a remote URL and have its contents pulled into parsing. [State whether parsed data is reflected in the response (in-band) or must be exfiltrated out-of-band (blind).]

## 4. Impact
An attacker can read local files such as configuration and credential stores, and make the server send outbound requests, which turns the parser into an SSRF primitive against internal services. On parsers that permit it, the `expect` wrapper or a similar feature extends this to code execution. [Record which files were read and whether an out-of-band channel was required.]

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
