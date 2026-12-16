# Finding: File Inclusion (LFI / RFI)


## 1. CWE
CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')

## 2. CVSS 4.0
- **Base score:** 8.7 (High)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated arbitrary file read. Raise VI and VA to High and re-score if the read escalates to code execution. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The `[PARAMETER]` parameter controls which file `[APPLICATION]` loads from disk, and the value is used without restricting it to an allowlist or canonicalizing the resulting path, so traversal sequences or wrapper schemes make the application read files outside the intended directory. [State whether it is local (LFI) or remote (RFI) and the mechanism, e.g. PHP `include()`.] The response returns the contents of the file the attacker names.

## 4. Impact
An attacker can read application source, configuration, and system files such as `/etc/passwd`, which often exposes credentials and secrets reused elsewhere. Where logs, session files, or PHP wrappers are reachable, the same parameter escalates to remote code execution through log or session poisoning. A remote-inclusion variant runs attacker-hosted code directly. [Record which files were readable and whether code execution was achieved.]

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
