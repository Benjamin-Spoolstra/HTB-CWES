### What is It:
A server side vulnerability where user input is passed directly to the server which evaluates the input as a valid directive, executes code, and reflects the result on a later page.  
### How to Find It
You can find SSI in pages that start with an `s` in their file extension name such as `.shtml`, `.shtm`, or `.stm`. These files will likely support the directive commands.
### How to Exploit it:
You can read internal server files or execute commands by using the below directives.
#### Commands:

| Command                       | Description                                     |
| ----------------------------- | ----------------------------------------------- |
| `<!--#printenv -->`           | Prints the backend server environment variables |
| `<!--#exec cmd="COMMAND" -->` | Remote Code Execution                           |
|                               |                                                 |

### How to Prevent It:
There are many ways to mitigate or remove SSI vulnerabilities altogether:
1. Sanitize user input
2. Validate user input
3. Restrict SSI to particular file extensions or directories
4. Disable commonly abused commands like `exec()` or `system()` to prevent code execution