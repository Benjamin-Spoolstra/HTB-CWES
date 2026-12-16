# Finding: OS Command Injection


## 1. CWE
CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable injection point that yields code execution. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The application builds an operating-system command that includes the value of `[PARAMETER]` and hands it to a shell without neutralizing shell metacharacters, so characters such as `;`, `|`, `&`, and `$()` terminate the intended command and append attacker-controlled ones. [State the feature, e.g. a ping/DNS/convert utility, and the account the command runs as.] The injected commands run with the privileges of the `[web server / service]` account.

## 4. Impact
An attacker can run arbitrary commands on the host and open an interactive shell, which gives direct access to the file system, locally stored credentials, and any internal network the host can reach. This is a full compromise of the application server and a foothold for lateral movement. [Record the account the commands run as and any path to privilege escalation found.]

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
