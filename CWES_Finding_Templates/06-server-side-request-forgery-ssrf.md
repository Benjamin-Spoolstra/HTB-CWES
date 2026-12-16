# Finding: Server-Side Request Forgery (SSRF)


## 1. CWE
CWE-918: Server-Side Request Forgery (SSRF)

## 2. CVSS 4.0
- **Base score:** 7.1 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N`
- Baseline for a typical case. It assumes an authenticated low-privilege user and confidentiality impact with an internal pivot. Set PR:N if the feature is unauthenticated. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The `[PARAMETER]` parameter makes the server issue a network request to a location the client supplies, and the destination is not restricted to an allowlist, so an attacker can aim the request at internal addresses or at alternative URL schemes. [State what the feature is meant to fetch, e.g. a webhook, URL preview, or PDF generator, and which schemes the server honors: http, https, file, gopher.]

## 4. Impact
An attacker can reach services that are not exposed to the internet, including cloud metadata endpoints, internal admin panels, and databases, using the server as a relay. Where the fetcher accepts the `file` scheme it reads local files, and where it accepts `gopher` it can craft requests to internal services, which can reach code execution. [Record which internal hosts or metadata responded.]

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
