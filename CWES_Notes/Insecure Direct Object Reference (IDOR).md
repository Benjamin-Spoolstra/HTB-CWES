### What is It:
A server-side vulnerability where a web application fails to check the authorization status of a request for a specific resource. In an application with IDOR vulnerabilities users may be able to read or modify other user's data without needing to authenticate or being authorized to perform such actions. 
### How to Find It
You can find IDORS by fuzzing the parameter values of state-changing actions or resource requests. A classic example is changing the `id` parameter value of a profile from `100` to `101` or some other value than `100`. If the new user's information is displayed to you that is an IDOR.
### How to Exploit it:
Once you've found an IDOR you can use it to guess the parameter value of a privileged user to gain administrator privileges or modify the data of other users in any way possible in the app. 
#### Discovery & Bypass Techniques
A plain incrementing `id` is only the simplest case. When the reference looks random or the obvious swap is blocked, these techniques expose IDORs that are easy to miss. If an ID looks random, decode it (base64, hex, or an MD5/SHA of a sequential value) before assuming it's unguessable.

| Technique                        | Example                                               | Description                                                       |
| -------------------------------- | ----------------------------------------------------- | ----------------------------------------------------------------- |
| Encoded / hashed IDs             | `MTA0` → `104` → `105` → `MTA1`                        | Decode, increment, re-encode to reach another user's object       |
| Add the parameter                | append `&id=2` where none was sent                    | Endpoint trusts a missing param and defaults to your own object   |
| Parameter pollution              | `?id=self&id=victim`                                  | Backend picks the last (or first) occurrence, bypassing the check |
| HTTP method swap                 | change `GET` to `POST`/`PUT`, or vice versa           | Authorization is only enforced on one method                      |
| ID as array / JSON               | `{"id":[2]}` or `id[]=2`                              | Wrapping defeats a strict type/ownership comparison               |
| Content-Type swap                | `application/json` ↔ `x-www-form-urlencoded`          | Alternate parser skips the access-control path                    |
| Wildcard / blank value           | `id=*`, `id=`                                         | Returns all records or bypasses the ownership filter              |

### How to Prevent It:
There are several ways application developers can prevent IDOR vulnerabilities:
1. Implement a robust role-based access control (RBAC) system that maps all objects and resources in the application to the associated user or group
2. Use a random, universally unique identifier (UUID) instead of a single ID for every application resource such that it can't be guessed or accessed directly