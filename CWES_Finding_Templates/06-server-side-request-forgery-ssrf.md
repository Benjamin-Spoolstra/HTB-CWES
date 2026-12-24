# Finding: Server-Side Request Forgery (SSRF)


## 1. CWE
CWE-918: Server-Side Request Forgery (SSRF)

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user and confidentiality impact with an internal pivot. Set PR:N if the feature is unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The `[PARAMETER]` parameter makes the server issue a network request to a location the client supplies, and the destination is not restricted to an allowlist, so an attacker can aim the request at internal addresses or at alternative URL schemes. [State what the feature is meant to fetch, e.g. a webhook, URL preview, or PDF generator, and which schemes the server honors: http, https, file, gopher.]

## 4. Impact
An attacker can reach services that are not exposed to the internet, including cloud metadata endpoints, internal admin panels, and databases, using the server as a relay. Where the fetcher accepts the `file` scheme it reads local files, and where it accepts `gopher` it can craft requests to internal services, which can reach code execution. [Record which internal hosts or metadata responded.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Restrict the destinations the server may fetch to an allowlist of hosts and schemes, and disable unused schemes such as file and gopher.
- Resolve the supplied hostname, confirm the resolved address is not an internal or link-local range, and reject redirects that point back into internal space.
- Protect cloud metadata by requiring the metadata service's header-based protection, for example IMDSv2 on AWS.

## 7. References
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PortSwigger, SSRF](https://portswigger.net/web-security/ssrf)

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
