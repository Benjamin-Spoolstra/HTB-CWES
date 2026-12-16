# Finding: GraphQL Introspection & Information Exposure


## 1. CWE
CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

## 2. CVSS 4.0
- **Base score:** 6.9 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N`
- Baseline for a typical case. It assumes unauthenticated introspection that exposes the schema. This scores the disclosure, not any follow-on exploitation. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
The GraphQL endpoint at `[ENDPOINT]` answers introspection queries, so the full schema, including every type, field, and mutation, is available to any client. [State whether field suggestions are also enabled and whether sensitive operations appear in the schema.]

## 4. Impact
An attacker gains a complete map of the API, including fields and mutations the application's own client never calls, which lowers the effort to find authorization gaps, injection points, and sensitive operations. The introspection itself is information disclosure, and it commonly precedes abuse of weak object-level authorization or injectable resolvers reached through the exposed schema. [Record any sensitive operations the schema revealed.]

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
