### What is It:
GraphQL vulnerabilities arise when applications fail to enforce proper request validations including feature implementations, such as introspection, missing authentication checks, or even authorization misses or bypasses. GraphQL vulnerabilities can often lead to information disclosure, data modification, and even remote code execution in rare cases. 

GraphQL queries are the most common interactions with GraphQL APIs. Queries read data from valid endpoints within the API. Mutations are another common interaction. They write or modify data in the GraphQL API. You read them from top to bottom with parameters contained inside parentheses and data being contained in an ordered list underneath parent object names. 
### How to Find It
GraphQL endpoints almost always start with an HTTP path of `/graphql` in outbound requests to the application server. If you see one of these you are almost always dealing with a GraphQL API.
### How to Exploit it:
Once you confirm the usage of GraphQL you can begin enumerating the allowed endpoints using the built-in Burp introspection query and map the relationships using GraphQL Voyager (https://apis.guru/graphql-voyager/). From there you can probe the data and check for information disclosure, injection attacks, and mutation manipulations.
### How to Prevent It:
There are several ways to prevent common GraphQL vulnerabilities:
1. Disable introspection queries
2. Avoid displaying verbose error messages directly to users
3. Validate and sanitize all user inputs to avoid injection attacks
4. Implement request size and timing rate limits to avoid excessive resource consumption attacks
5. Implement proper resource access controls and authentication flows