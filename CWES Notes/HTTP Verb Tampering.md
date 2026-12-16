### What is It:
A server-side vulnerability where a web application fails to properly validate or restrict certain HTTP request methods, or verbs, from being used. This vulnerability can be severe if they apply to parts of the application that can modify sensitive data.
### How to Find It
To find HTTP verb tampering vulnerabilities identify sensitive endpoints that return `401` or `403` HTTP response codes using standard methods like `GET` or `POST`. If you find one try entering some of the below methods and see if you get any different behavior or HTTP response codes. 
#### Safe HTTP Methods:

| Method    | Description                                                                                                   |
| --------- | ------------------------------------------------------------------------------------------------------------- |
| `OPTIONS` | Describes the accepted HTTP request methods                                                                   |
| `HEAD`    | Displays only the HTTP headers in the response                                                                |
| `TRACE`   | Echoes the request of the client back in the response as a diagnostic test                                    |
| `Query`   | Requests a resource from the server by placing parameters in the body of the request rather than request path |
It is generally not recommended to use HTTP methods like `PUT`, `DELETE`, `PATCH`, or `DELETE` when testing for HTTP verb tampering as these could unintentionally modify data on the backend server. 
### How to Exploit it:
Once HTTP verb tampering is confirmed you can test some more unsafe methods, when explicitly approved, to see if you can modify data to escalate privileges or bypass authentication or authorization checks. HTTP verb tampering is commonly used for `401` or `403` bypass methods if improperly implemented on the web application. 
### How to Prevent It:
There are several ways to mitigate HTTP verb tampering vulnerabilities:
1. Implement HTTP verb whitelists if you only need certain HTTP methods allowed, blacklists often fail
2. Use the same HTTP method across the entire application as this promotes consistency and prevents implementation gaps where HTTP verb tampering vulnerabilities arise