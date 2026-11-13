package noads

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestEntrypointUpstreamTemplate(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	raw, err := os.ReadFile(filepath.Join("contrib", "docker", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(raw), "\nconfigure_password\n", 2)
	if len(parts) != 2 {
		t.Fatal("configure_password marker not found in entrypoint.sh")
	}
	script := parts[0] + "\nconfigure_upstreams >/dev/null\n"

	username := "nobody"
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}

	cases := []struct {
		name         string
		primary      string
		secondary    string
		wantTemplate bool
		wantForward  bool
	}{
		{name: "default_presets", wantTemplate: true, wantForward: true},
		{name: "public_custom_v4_v6", primary: "tls://1.1.1.1%cloudflare-dns.com 2606:4700:4700::1111 [::ffff:8.8.8.8]:53 172.217.16.142 dns.google.", wantTemplate: true, wantForward: true},
		{name: "disabled", primary: "none", wantTemplate: false, wantForward: false},
		{name: "rfc1918_192_168", primary: "192.168.1.1", wantTemplate: false, wantForward: true},
		{name: "rfc1918_10_port", primary: "dns://10.0.0.1:5353", wantTemplate: false, wantForward: true},
		{name: "rfc1918_172_17", primary: "172.17.0.1", wantTemplate: false, wantForward: true},
		{name: "loopback_v4", primary: "127.0.0.1:5335", wantTemplate: false, wantForward: true},
		{name: "loopback_v6", primary: "[::1]:5335", wantTemplate: false, wantForward: true},
		{name: "ula_v6", primary: "fd00::1", wantTemplate: false, wantForward: true},
		{name: "link_local_v6", primary: "[fe80::1]:53", wantTemplate: false, wantForward: true},
		{name: "v4_mapped_private", primary: "[::ffff:192.168.1.1]:53", wantTemplate: false, wantForward: true},
		{name: "local_domain", primary: "router.lan.", wantTemplate: false, wantForward: true},
		{name: "single_label", primary: "gateway", wantTemplate: false, wantForward: true},
		{name: "mixed_public_and_local", primary: "cloudflare", secondary: "192.168.1.1", wantTemplate: false, wantForward: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			runDir := filepath.Join(tmp, "run")
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"NOADS_DIR=" + filepath.Join(tmp, "data"),
				"NOADS_CACHE=" + filepath.Join(tmp, "cache"),
				"NOADS_RUN=" + runDir,
				"NOADS_CONFIG=" + filepath.Join(tmp, "etc", "Corefile"),
				"NOADS_USER=" + username,
				"UPSTREAM_PRIMARY=" + tc.primary,
				"UPSTREAM_SECONDARY=" + tc.secondary,
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("entrypoint failed: %v\n%s", err, out)
			}
			gotBytes, err := os.ReadFile(filepath.Join(runDir, "upstream.conf"))
			if err != nil {
				t.Fatal(err)
			}
			got := string(gotBytes)
			hasTemplate := strings.Contains(got, "template IN ANY 10.in-addr.arpa")
			hasSOA := strings.Contains(got, `authority "{{ .Zone }} 3600 IN SOA localhost. nobody.invalid. (1 3600 1200 604800 3600)"`)
			hasForward := strings.Contains(got, "forward . ")
			if hasTemplate != tc.wantTemplate {
				t.Errorf("hasTemplate = %v, want %v:\n%s", hasTemplate, tc.wantTemplate, got)
			}
			if tc.wantTemplate && !hasSOA {
				t.Errorf("missing literal {{ .Zone }} SOA authority:\n%s", got)
			}
			if hasForward != tc.wantForward {
				t.Errorf("hasForward = %v, want %v:\n%s", hasForward, tc.wantForward, got)
			}
		})
	}
}
