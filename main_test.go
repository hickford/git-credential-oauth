package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestConfig(t *testing.T) {
	for key, c := range configByHost {
		if key == "android.googlesource.com" || key == "gist.github.com" {
			continue
		}
		if !strings.Contains(c.Endpoint.AuthURL, key) {
			t.Errorf("bad auth url for key %s: %s", key, c.Endpoint.AuthURL)
		}
		if !strings.Contains(c.Endpoint.TokenURL, key) {
			t.Errorf("bad token url for key %s: %s", key, c.Endpoint.TokenURL)
		}
		if c.Endpoint.DeviceAuthURL != "" && !strings.Contains(c.Endpoint.DeviceAuthURL, key) {
			t.Errorf("bad device auth url for key %s: %s", key, c.Endpoint.DeviceAuthURL)
		}
	}
}

func TestPasswordExpiry(t *testing.T) {
	now := time.Now()
	expiry := now.Add(time.Hour)
	short := now.Add(5 * time.Second)
	for _, tc := range []struct {
		name  string
		token oauth2.Token
		want  time.Time
	}{
		{"refreshable", oauth2.Token{Expiry: expiry, RefreshToken: "refresh"}, expiry.Add(-10 * time.Second)},
		{"no refresh token", oauth2.Token{Expiry: expiry}, expiry},
		{"short lifetime", oauth2.Token{Expiry: short, RefreshToken: "refresh"}, short},
		{"no expiry", oauth2.Token{RefreshToken: "refresh"}, time.Time{}},
	} {
		if got := passwordExpiry(&tc.token, now); !got.Equal(tc.want) {
			t.Errorf("%s: password expiry = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestQR(t *testing.T) {
	msg := os.Getenv("QR_MSG")
	if msg == "" {
		t.Skip("no QR_MSG set, skipping")
	}
	if err := writeQRCode(os.Stdout, msg); err != nil {
		t.Fatal(err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("key=value")
	f.Add("key=")
	f.Add("==")
	f.Add("\n\n\n")
	f.Add("key=value=long")
	f.Add("wwwauth[]=value1\nwwwauth[]=value2")
	f.Fuzz(func(_ *testing.T, s string) {
		parse(s)
	})
}

func TestCheckOutput(t *testing.T) {
	if err := checkOutput(map[string]string{"username": "oauth2", "password": "token"}); err != nil {
		t.Error(err)
	}
	for _, v := range []string{"x\nhost=github.com", "x\rhost=github.com", "x\r\nhost=github.com", "x\x00"} {
		for _, key := range []string{"password", "credential", "oauth_refresh_token"} {
			if checkOutput(map[string]string{key: v}) == nil {
				t.Errorf("%s with value %q was accepted", key, v)
			}
		}
	}
	if checkOutput(map[string]string{"bad\nkey": "val"}) == nil {
		t.Error("key with newline was accepted")
	}
}
