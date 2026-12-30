package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Let Git run the test binary as its OAuth helper.
func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_OAUTH_HELPER") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestConcurrentRefresh(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	// Model another process saving its replacement after the first recheck.
	// The initial lookup and first recheck both return the expired pair.
	storage := `!f() {
        if test -f ready; then
            echo username=$STORED_USER
            echo password=new-access
            echo password_expiry_utc=4102444800
            echo oauth_refresh_token=$STORED_REFRESH
        else
            if test -f seen; then : >ready; fi
            : >seen
            echo username=oauth2
            echo password=expired
            echo password_expiry_utc=1
            echo oauth_refresh_token=old
        fi
    }; f`

	for _, tc := range []struct {
		name, code, username, refresh string
		wantLogin                     bool
	}{
		{"invalid grant", "invalid_grant", "oauth2", "new-refresh", false},
		{"token already used", "unauthorized_client", "oauth2", "new-refresh", false},
		{"different account", "invalid_grant", "other", "new-refresh", true},
		{"unchanged token", "invalid_grant", "oauth2", "old", true},
		{"unrelated error", "invalid_client", "oauth2", "new-refresh", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use device authorization so a fallback login hits the test
			// server without opening a browser.
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login/oauth/device_authorization" {
					http.Error(w, "login required", http.StatusBadRequest)
					return
				}
				if r.FormValue("refresh_token") != "old" {
					t.Errorf("unexpected authorization request to %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, `{"error":%q,"error_description":"token was already used"}`, tc.code)
			}))
			defer server.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "git",
				"-c", "credential.helper="+storage,
				"-c", `credential.helper=!"$HELPER" -device`,
				"credential", "fill")
			cmd.Dir = t.TempDir()
			cmd.WaitDelay = time.Second
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
				"GIT_TERMINAL_PROMPT=0",
				"GORACE=atexit_sleep_ms=0", // Don't delay nested helper exits under -race.
				"GO_WANT_OAUTH_HELPER=1", "HELPER=" + os.Args[0],
				"STORED_USER=" + tc.username, "STORED_REFRESH=" + tc.refresh,
			}
			cmd.Stdin = strings.NewReader(fmt.Sprintf("url=%s\nwwwauth[]=Basic realm=\"Gitea\"\n\n", server.URL))
			out, err := cmd.CombinedOutput()
			if tc.wantLogin {
				if err == nil || !strings.Contains(string(out), "login required") {
					t.Fatalf("expected login, got %v\n%s", err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("credential fill: %v\n%s", err, out)
			}
			got := parse(string(out))
			if got["password"] != "new-access" || got["oauth_refresh_token"] != "new-refresh" || got["password_expiry_utc"] != "4102444800" {
				t.Errorf("expected the other process's credential, got %s", out)
			}
		})
	}
}
