package main

import (
	"os"
	"strings"
	"testing"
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

func TestSelectAuthFlow(t *testing.T) {
	tests := []struct {
		name               string
		auto               bool
		device             bool
		hasWebBrowser      bool
		tty                bool
		supportsDeviceFlow bool
		want               authFlow
		wantErr            bool
	}{
		{
			name:               "default without auto uses browser even if headless",
			auto:               false,
			hasWebBrowser:      false,
			tty:                true,
			supportsDeviceFlow: true,
			want:               authFlowBrowser,
		},
		{
			name:               "default with device uses device",
			auto:               false,
			device:             true,
			hasWebBrowser:      true,
			supportsDeviceFlow: true,
			want:               authFlowDevice,
		},
		{
			name:               "auto browser when available",
			auto:               true,
			hasWebBrowser:      true,
			tty:                true,
			supportsDeviceFlow: true,
			want:               authFlowBrowser,
		},
		{
			name:               "auto device when no browser and tty supports device flow",
			auto:               true,
			tty:                true,
			supportsDeviceFlow: true,
			want:               authFlowDevice,
		},
		{
			name:               "auto none when no browser and host lacks device flow",
			auto:               true,
			tty:                true,
			supportsDeviceFlow: false,
			want:               authFlowNone,
		},
		{
			name:               "auto none when no browser and no tty",
			auto:               true,
			tty:                false,
			supportsDeviceFlow: true,
			want:               authFlowNone,
		},
		{
			name:    "conflicting auto and device",
			auto:    true,
			device:  true,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectAuthFlow(tc.auto, tc.device, tc.hasWebBrowser, tc.tty, tc.supportsDeviceFlow)
			if (err != nil) != tc.wantErr {
				t.Fatalf("selectAuthFlow() error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("selectAuthFlow() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWebBrowserAvailable(t *testing.T) {
	tests := []struct {
		name string
		goos string
		env  map[string]string
		want bool
	}{
		{
			name: "windows desktop",
			goos: "windows",
			want: true,
		},
		{
			name: "windows ssh with tty",
			goos: "windows",
			env:  map[string]string{"SSH_TTY": "1"},
			want: false,
		},
		{
			name: "windows ssh without tty",
			goos: "windows",
			env:  map[string]string{"SSH_CONNECTION": "::1 1234 ::1 22"},
			want: false,
		},
		{
			name: "darwin desktop",
			goos: "darwin",
			want: true,
		},
		{
			name: "darwin ssh",
			goos: "darwin",
			env:  map[string]string{"SSH_CONNECTION": "1.2.3.4 1234 5.6.7.8 22"},
			want: false,
		},
		{
			name: "linux x11 desktop",
			goos: "linux",
			env:  map[string]string{"XDG_SESSION_TYPE": "x11", "DISPLAY": ":0"},
			want: true,
		},
		{
			name: "linux wayland desktop",
			goos: "linux",
			env:  map[string]string{"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
			want: true,
		},
		{
			name: "linux tty",
			goos: "linux",
			env:  map[string]string{"XDG_SESSION_TYPE": "tty"},
			want: false,
		},
		{
			name: "linux headless without display",
			goos: "linux",
			want: false,
		},
		{
			name: "linux ssh with forwarded display env",
			goos: "linux",
			env:  map[string]string{"SSH_TTY": "/dev/pts/0", "DISPLAY": ":0"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			if got := webBrowserAvailable(tc.goos, getenv); got != tc.want {
				t.Errorf("webBrowserAvailable(%q) = %v, want %v", tc.goos, got, tc.want)
			}
		})
	}
}
