# Roadmap

## Cache

- **A place of the caller's choice:** the path of the file, or the directory
  it goes in, in place of the system temp directory, which many systems empty.
- **Signing in afresh:** an option that drops the cached token first.
- **Many scopes:** they are all in the file's name, so with about six of
  Google's it is longer than a file name can be, and `GetToken` fails.
- **A broken cache file** is an error until somebody deletes it. Signing in
  again would do.
- **Tokens that `GetClient` refreshes** stay in memory. A provider that
  replaces the refresh token each time then refuses the cached one.

## Signing in

- **A refresh that fails** opens the browser whatever the reason, being
  offline included. Say why it failed, and open the browser only where the
  provider refused the token.
- **Google's refresh token** comes with the first consent only, unless the
  consent page is asked for each time. After the cache is lost, the new token
  has none, and the browser opens again whenever it expires.
- **A verification file:** serve a file with a given path and content from
  the local server, for a provider that checks one.
- **Messages on standard error:** what is printed goes to standard output,
  where it mixes with the program's own.
