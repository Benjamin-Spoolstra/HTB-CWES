### What is It:
A server side vulnerability where a backend web server can be coerced into making requests to attacker-defined endpoints such as internal addresses or malicious external endpoints. 
### How to Find It
SSRF vulnerabilities typically originate from client-side source specifications such as a URL or IP. If these parameters are directly passed to the backend server via web requests then attackers may be able to control the behavior of the backend server. 

NOTE: Blind SSRF can be found by inputting a controlled IP and reviewing inbound requests from the server in the connection logs. It can be used to identify information about the internal components of the backend web server based on error messages or differences in responses.
### How to Exploit it:
If an SSRF is confirmed you may be able to conduct internal port scans or leak sensitive data internally using the `http`, `https`, `file`, or `gopher` URL schemes. In rare cases you may be able to coerce the server to download files, such as a reverse shell, that you host on a controllable endpoint and achieve remote code execution
#### Commands:

| Command                                    | Description                                              |
| ------------------------------------------ | -------------------------------------------------------- |
| `http://ADDRESS`                           | Normal HTTP request                                      |
| `https://ADDRESS`                          | Normal HTTPS request                                     |
| `file:///path/to/file`                     | LFI (Internal Data Disclosure)                           |
| `gopher://IP:PORT/_METHOD+arbitrary_bytes` | Common RCE Vector (Be Sure to URL encode entire request) |

### How to Prevent It:
There are several ways to mitigate SSRF vulnerabilities:
1. Restrict remote origins to a whitelist and blacklist local or private addresses (e.g. localhost, 127.0.0.1)
2. Restrict the allowed URL schema and type to prevent unauthorized outbound requests
3. Restrict outbound server requests to untrusted domains using strict firewall rules
4. Segment the backend server away from remote attackers to prevent abuse