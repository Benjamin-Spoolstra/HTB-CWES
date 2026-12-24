# Finding: SQL Injection (SQLi)


## 1. CWE
CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')

## 2. CVSS 4.0
- **Base score:** 9.3 (Critical)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes an unauthenticated, network-reachable injection point with read and write access to the database. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Overview
The `[PARAMETER]` parameter on `[ENDPOINT]` passes user input into a SQL query without parameterization or escaping, so input containing SQL syntax changes the query the database runs instead of being read as data. [Name the injection type observed: in-band/UNION-based, error-based, or boolean/time-based blind, and the database, e.g. MySQL/MSSQL/PostgreSQL.]

## 4. Impact
An attacker can read and modify `[DATABASE]`, including `[credentials / password hashes / PII]`. Where the database account allows it, the same access extends to writing files into the web root or running operating-system commands through database functionality. Where the vulnerable query backs authentication, the input bypasses the login and returns a session as an arbitrary user. [Record the privilege level reached and whether stacked queries or file privileges were available.]

## 5. Affected Components
*Custom to the environment. Record during testing.*

- **URL / endpoint:** `[ ]`
- **Parameter / input / header:** `[ ]`
- **HTTP method:** `[ ]`
- **Software / version (where applicable):** `[ ]`
- **Access required (unauthenticated / role):** `[ ]`

## 6. Recommendations
- Use parameterized queries or prepared statements for every database call, so input is always bound as data and never concatenated into the query string.
- Give the application's database account only the rights it needs. Remove FILE, write, and administrative privileges it does not use, which blocks the escalation from read to file write or command execution.
- Validate input against an allowlist of expected type, length, and format as a second layer, and prefer an ORM or query builder's safe interfaces over hand-built SQL.

## 7. References
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [PortSwigger, SQL injection](https://portswigger.net/web-security/sql-injection)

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
