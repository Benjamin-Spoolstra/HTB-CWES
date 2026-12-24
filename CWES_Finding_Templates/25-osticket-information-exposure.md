# Finding: osTicket Information Exposure / Trust Abuse


## 1. CWE
CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated information disclosure. The finding is a pivot rather than a direct host compromise. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The osTicket instance at `[URL]` accepts unauthenticated ticket creation and issues or exposes an internal email address for the queue, and the surrounding workflow trusts messages that arrive at that address. [State what information is exposed and which downstream system trusts it.]

## 4. Impact
An attacker can obtain an organization email address and read replies sent to the ticket, which is enough to complete email-based registration or verification on a system that trusts that domain, such as a gated `[GitLab / chat]` instance. The ticket system becomes a channel to pivot into other applications. [Record the address obtained and the system it unlocked.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Do not grant access to another system based only on holding an email address at the organization's domain. Require independent verification for gated services.
- Treat addresses the ticket system issues as untrusted for registration or password-reset flows elsewhere.
- Separate the mail domain used for unauthenticated support from any domain used to establish trust between internal applications.

## 7. References
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
- [OWASP, Business Logic testing guidance](https://owasp.org/www-project-web-security-testing-guide/)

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
