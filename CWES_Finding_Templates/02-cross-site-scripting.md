# Finding: Cross-Site Scripting (XSS)


## 1. CWE
CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

## 2. CVSS 4.0
- **Base score:** 5.1 (Medium)
- **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N`
- Baseline for a typical case. It assumes a reflected injection that needs a victim to open a crafted link. For a stored instance, remove UI and raise the impact metrics. Re-score with the FIRST calculator (https://www.first.org/cvss/calculator/4.0) once you know the real access level and impact.

## 3. Description
Input supplied through `[PARAMETER]` is placed into `[the response / the stored content]` at `[LOCATION]` without the output encoding the surrounding context requires, so a payload containing markup or script is parsed by the victim's browser instead of shown as text. [State the type (reflected, stored, or DOM-based) and the context of the sink: HTML body, tag attribute, or JavaScript string.] The injected script runs in the origin of `[APPLICATION]` with the victim's session.

## 4. Impact
Script running in the victim's browser can read session cookies and tokens that lack the HttpOnly flag, send requests as the victim, and rewrite the page to capture keystrokes or credentials. For an authenticated victim this leads to session hijacking and actions taken on their behalf. A stored instance reaches every user who views `[the affected content]`, with no interaction beyond loading the page. [Record the victim role targeted and what the payload retrieved.]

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
