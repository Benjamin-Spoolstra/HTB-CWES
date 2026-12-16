# Finding: Shellshock Unauthenticated RCE via CGI


## 1. CWE
CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable CGI endpoint backed by a vulnerable Bash. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The server at `[URL]` exposes a CGI endpoint backed by a Bash version affected by Shellshock (`[CVE-2014-6271]` and related), where crafted environment variables, set from request headers such as `User-Agent`, are evaluated as commands by the shell. [State the endpoint and the Bash version.]

## 4. Impact
An unauthenticated attacker can run commands as the `[web server]` account by sending a crafted header to the CGI endpoint, which gives a shell on the host over the network. [Confirm the endpoint is CGI-backed and record the account.]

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
