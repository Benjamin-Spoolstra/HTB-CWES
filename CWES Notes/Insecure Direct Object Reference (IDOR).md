### What is It:
A server-side vulnerability where a web application fails to check the authorization status of a request for a specific resource. In an application with IDOR vulnerabilities users may be able to read or modify other user's data without needing to authenticate or being authorized to perform such actions. 
### How to Find It
You can find IDORS by fuzzing the parameter values of state-changing actions or resource requests. A classic example is changing the `id` parameter value of a profile from `100` to `101` or some other value than `100`. If the new user's information is displayed to you that is an IDOR.
### How to Exploit it:
Once you've found an IDOR you can use it to guess the parameter value of a privileged user to gain administrator privileges or modify the data of other users in any way possible in the app. 
### How to Prevent It:
There are several ways application developers can prevent IDOR vulnerabilities:
1. Implement a robust role-based access control (RBAC) system that maps all objects and resources in the application to the associated user or group
2. Use a random, universally unique identifier (UUID) instead of a single ID for every application resource such that it can't be guessed or accessed directly