package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const recheckEnv = "GIT_CREDENTIAL_OAUTH_RECHECK"

// Two Git processes can present the same single-use refresh token. If the
// server rejects ours, look for the replacement saved by the other process.
func rotatedCredential(ctx context.Context, git string, input map[string]string, err error) map[string]string {
	var rejection *oauth2.RetrieveError
	if git == "" || !errors.As(err, &rejection) {
		return nil
	}
	// Forgejo reports a reused token as unauthorized_client.
	reused := rejection.ErrorCode == "unauthorized_client" && rejection.ErrorDescription == "token was already used"
	if rejection.ErrorCode != "invalid_grant" && !reused {
		return nil
	}

	// Ask for the same account, without passing the rejected token to Git.
	keys := []string{"protocol", "host", "username", "path"}
	var query strings.Builder
	for _, key := range keys {
		v := input[key]
		if v == "" && key == "path" {
			continue
		}
		if v == "" || strings.ContainsAny(v, "\r\n\x00") {
			return nil
		}
		fmt.Fprintf(&query, "%s=%s\n", key, v)
	}

	// Git saves the new credential only after authenticating with it.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, delay := range []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond} {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		cmd := exec.CommandContext(ctx, git, "-c", "credential.interactive=false", "credential", "fill")
		cmd.Env = append(os.Environ(), recheckEnv+"=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=")
		cmd.Stdin = strings.NewReader(query.String())
		cmd.WaitDelay = 100 * time.Millisecond
		data, err := cmd.Output()
		if err != nil {
			continue
		}
		stored := parse(string(data))
		for _, key := range keys {
			if stored[key] != input[key] {
				return nil
			}
		}
		expiry, err := strconv.ParseInt(stored["password_expiry_utc"], 10, 64)
		if err != nil || expiry <= time.Now().Unix() || stored["password"] == "" ||
			stored["oauth_refresh_token"] == "" || stored["oauth_refresh_token"] == input["oauth_refresh_token"] {
			continue
		}
		return stored
	}
	return nil
}
