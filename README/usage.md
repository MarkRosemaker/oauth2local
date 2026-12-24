```sh
go get github.com/MarkRosemaker/oauth2local
```

Register your program with the provider, and `http://localhost:8080/callback` as its redirect URL. Then ask for a client
and use it as any other. This prints the names of a person's Google calendars:

```go
package main

import (
	"context"
	"io"
	"log"
	"os"

	"github.com/MarkRosemaker/oauth2local"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func main() {
	// opens the browser on the first run, and reuses the token on later ones
	client, err := oauth2local.GetClient(context.Background(), &oauth2.Config{
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Endpoint:     google.Endpoint,
		Scopes:       []string{"https://www.googleapis.com/auth/calendar.readonly"},
	}, "my-calendar-tool")
	if err != nil {
		log.Fatal(err)
	}

	res, err := client.Get("https://www.googleapis.com/calendar/v3/users/me/calendarList?fields=items(summary)")
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()

	if _, err := io.Copy(os.Stdout, res.Body); err != nil {
		log.Fatal(err)
	}
}
```

- **The sign-in has five minutes.** Where no browser opens, the address to visit is printed.
- **To sign in again,** for example as somebody else, delete the directory with the service's name in the system temp directory.
- **An empty service name** caches nothing, so the browser opens on every run.
