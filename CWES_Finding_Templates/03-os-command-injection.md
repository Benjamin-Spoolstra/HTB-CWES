# Finding: OS Command Injection


## 1. CWE
CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable injection point that yields code execution. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The application builds an operating-system command that includes the value of `[PARAMETER]` and hands it to a shell without neutralizing shell metacharacters, so characters such as `;`, `|`, `&`, and `$()` terminate the intended command and append attacker-controlled ones. [State the feature, e.g. a ping/DNS/convert utility, and the account the command runs as.] The injected commands run with the privileges of the `[web server / service]` account.

## 4. Impact
An attacker can run arbitrary commands on the host and open an interactive shell, which gives direct access to the file system, locally stored credentials, and any internal network the host can reach. This is a full compromise of the application server and a foothold for lateral movement. [Record the account the commands run as and any path to privilege escalation found.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Avoid handing user input to a shell. Call the target program directly through an API that takes an argument array, so shell metacharacters carry no meaning.
- Replace the shell-out with a native library call wherever one exists, for example an HTTP client or a DNS resolver instead of invoking curl or nslookup.
- Where a command is unavoidable, validate input against a strict allowlist and run the process with the lowest privilege that still works.

## 7. References
- [CWE-78](https://cwe.mitre.org/data/definitions/78.html)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [PortSwigger, OS command injection](https://portswigger.net/web-security/os-command-injection)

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
