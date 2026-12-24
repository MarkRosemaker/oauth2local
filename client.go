package oauth2local

import (
	"context"
	"net/http"

	"golang.org/x/oauth2"
)

// GetClient returns an HTTP client that authenticates with the token
// [GetToken] gets for cfg and service, and refreshes it as it expires. A token
// refreshed that way is not written to the cache.
func GetClient(ctx context.Context, cfg *oauth2.Config, service string) (*http.Client, error) {
	tkn, err := GetToken(ctx, cfg, service)
	if err != nil {
		return nil, err
	}

	return cfg.Client(ctx, tkn), nil
}
