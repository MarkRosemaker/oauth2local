`oauth2local` is a Go package that gets an OAuth 2.0 token for a command-line program through the user's browser.

It is for programs that a person runs on their own computer and that use an API on their behalf, such as Google
Calendar. The person signs in once, in the browser, and later runs use the token that was kept.

`GetToken` starts a server on `localhost:8080`, opens `/auth`, which redirects to the provider's consent page, and
exchanges the code the provider sends back to `/callback`. With a service name, the token is cached under the system
temp directory, one file per set of scopes that only the user can read, and refreshed when it expires. `GetClient`
returns an `*http.Client` that uses that token.
