// Package serviceaccount signs an example in as a service account
// (CONTRACT.md §12, the client_credentials grant). The examples that ask AXIAM
// for decisions about other principals need one: its role must grant
// authz:check_as, and an OAuth2 client's own token is not admitted on the
// authorization check.
package serviceaccount

import (
	"context"
	"log"
	"time"

	axiam "github.com/ilpanich/axiam-go-sdk"
)

// SignIn signs client in and keeps it signed in until ctx ends. The client
// needs WithOidcClientID and WithOidcClientSecret set to the service account's
// credentials.
//
// The first sign-in happens before SignIn returns: on an error, do not start
// serving. The grant has no refresh token, so it is repeated before the token
// expires; if that keeps failing the old token expires and every decision
// fails, which denies. onToken, when not nil, receives each access token.
func SignIn(ctx context.Context, client *axiam.Client, tenantID string, onToken func(axiam.Sensitive)) error {
	signIn := func() (time.Duration, error) {
		tokens, err := client.LoginClientCredentials(ctx, axiam.LoginClientCredentialsParams{
			TenantID:          tenantID,
			AdoptAsCredential: true,
		})
		if err != nil {
			return 0, err
		}
		if onToken != nil {
			onToken(tokens.AccessToken)
		}
		// A minute early, and never in a tight loop.
		return max(time.Duration(tokens.ExpiresIn-60)*time.Second, 10*time.Second), nil
	}

	wait, err := signIn()
	if err != nil {
		return err
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if wait, err = signIn(); err != nil {
				log.Printf("service account sign-in: %v", err)
				wait = 10 * time.Second
			}
		}
	}()
	return nil
}
