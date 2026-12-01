package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const prodConfig = "../../tinfoil-config.yml"

func readProd(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(prodConfig)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// devVariant is today's prod config with every setting the dev plan changes
// (docs: fount dev-edge-plan.md, "The dev edge's config").
func devVariant(t *testing.T, prod string) string {
	t.Helper()
	pairs := []string{
		"mx1.fountbox.com,mx2.fountbox.com", "mx1.dev.fountbox.com,mx2.dev.fountbox.com",
		`"boot.fountbox.com"`, `"boot.dev.fountbox.com"`,
		`"@fountbox.com"`, `"@dev.fountbox.com"`,
		"fount-mail-063207099341", "fount-mail-dev-277707116697",
		"fount-mail-bootlog-063207099341", "fount-mail-dev-bootlog-277707116697",
		"fount-mail-routing-backup-063207099341", "fount-mail-dev-routing-backup-277707116697",
		"vault-a.fount.containers.tinfoil.dev", "dev-vault-a.fount.containers.tinfoil.dev",
		"vault-b.fount.containers.tinfoil.dev", "dev-vault-b.fount.containers.tinfoil.dev",
		"out.fountbox.com", "out.dev.fountbox.com",
		`DKIM_SELECTOR: "f1"`, `DKIM_SELECTOR: "d1"`,
		`RECOVERY_RP_ID: "fount.sh"`, `RECOVERY_RP_ID: "id.fount.sh"`,
	}
	dev := prod
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(dev, pairs[i]) {
			t.Fatalf("prod config has no %q", pairs[i])
		}
		dev = strings.ReplaceAll(dev, pairs[i], pairs[i+1])
	}
	for _, k := range []string{"KEYSET_COMMITMENT", "SEND_KEYSET_COMMITMENT", "OPERATOR_KEY", "SEND_RELAY_PINS", "GATEWAY_CLIENT_PINS"} {
		dev = setEnv(t, dev, k, strings.Repeat("d", 64))
	}
	dev = setEnv(t, dev, "ENTITLEMENT_VERIFY_KEY", "ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGU=")
	dev = setEnv(t, dev, "COORDINATOR_AUTHORITY_KEY", "ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGV2ZGU=")
	return strings.Replace(dev, "# Fount Fleet mail edge", "# Fount Fleet DEV mail edge", 1)
}

// setEnv replaces the value of every `- KEY: "..."` line.
func setEnv(t *testing.T, text, key, value string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	found := false
	for i, l := range lines {
		indent, rest, ok := strings.Cut(l, "- "+key+": \"")
		if !ok || strings.TrimSpace(indent) != "" {
			continue
		}
		_, tail, _ := strings.Cut(rest, `"`)
		lines[i] = indent + "- " + key + `: "` + value + `"` + tail
		found = true
	}
	if !found {
		t.Fatalf("no env %s", key)
	}
	return strings.Join(lines, "\n")
}

func check(t *testing.T, prod, dev string) (allowed, same, flagged []string) {
	t.Helper()
	dir := t.TempDir()
	p, d := filepath.Join(dir, "prod.yml"), filepath.Join(dir, "dev.yml")
	if err := os.WriteFile(p, []byte(prod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d, []byte(dev), 0o600); err != nil {
		t.Fatal(err)
	}
	allowed, same, flagged, err := compareFiles(p, d)
	if err != nil {
		t.Fatal(err)
	}
	return allowed, same, flagged
}

func TestProdMatchesItself(t *testing.T) {
	prod := readProd(t)
	allowed, same, flagged := check(t, prod, prod)
	if len(allowed)+len(flagged) > 0 {
		t.Fatalf("allowed %v, flagged %v", allowed, flagged)
	}
	if len(same) == 0 {
		t.Fatal("prod against itself reports no settings left at prod's value")
	}
}

func TestDevVariantPasses(t *testing.T) {
	prod := readProd(t)
	allowed, same, flagged := check(t, prod, devVariant(t, prod))
	if len(flagged) > 0 {
		t.Fatalf("flagged:\n%s", strings.Join(flagged, "\n"))
	}
	if len(same) > 0 {
		t.Fatalf("left at prod's value:\n%s", strings.Join(same, "\n"))
	}
	// Every container's MAIL_DOMAIN, both allowlists, the buckets and the keys.
	if len(allowed) < 25 {
		t.Fatalf("only %d allowed differences seen:\n%s", len(allowed), strings.Join(allowed, "\n"))
	}
}

func TestFlagsDrift(t *testing.T) {
	prod := readProd(t)
	dev := devVariant(t, prod)
	digest := "sha256:46d60b71cd3bbe54bbb782c518c3a8a9e20cffdc7c5822f0c68a470b37208c93"
	if !strings.Contains(prod, digest) {
		t.Fatalf("update the test: prod no longer pins %s", digest)
	}
	cases := []struct {
		name, old, new, want string
	}{
		{"image", "fount-mail-edge@" + digest, "fount-mail-edge@sha256:" + strings.Repeat("0", 64), "containers[name=mail-core].image"},
		{"image of one container", "image: \"ghcr.io/fount-labs/fount-mail-edge@" + digest + "\" # set by release, same digest", "image: \"ghcr.io/fount-labs/fount-mail-edge@sha256:" + strings.Repeat("1", 64) + "\" # set by release, same digest", "containers[name=forwarder].image"},
		{"cvm", "cvm-version: 0.14.19", "cvm-version: 0.14.18", "cvm-version"},
		{"memory", "memory: 8192", "memory: 4096", "memory"},
		{"keys", "keys: [mail-sign, transfer]", "keys: [mail-sign, transfer, mail-tls]", "containers[name=mail-core].keys"},
		{"new env", `      - CORE_API: "mail-core:8080"`, "      - CORE_API: \"mail-core:8080\"\n      - RECOVERY_ORIGIN: \"https://x\"", "RECOVERY_ORIGIN: only in dev"},
		{"send enabled", `SEND_ENABLED: "1"`, `SEND_ENABLED: "0"`, "SEND_ENABLED"},
		{"acme", `ACME_DIRECTORY: "https://acme-v02.api.letsencrypt.org/directory"`, `ACME_DIRECTORY: "https://acme-staging-v02.api.letsencrypt.org/directory"`, "ACME_DIRECTORY"},
		{"egress host", "      - acme-v02.api.letsencrypt.org", "      - example.com", "networks.edge.allow"},
		{"extra egress host", "      - out.dev.fountbox.com", "      - out.dev.fountbox.com\n      - example.com", "networks.sendout.allow"},
		{"open network", "  sendnet: {}", "  sendnet:\n    egress: open", "sendnet"},
		{"shim path", "    - /sent/query\n", "    - /sent/query\n    - /debug\n", "shim.paths"},
		{"healthcheck", "      retries: 3\n      start_period: 1m\n    env:\n      - MAIL_HOSTNAMES", "      retries: 9\n      start_period: 1m\n    env:\n      - MAIL_HOSTNAMES", "healthcheck.retries"},
		{"vault host not in VAULT_HOSTS", "      - dev-vault-a.fount.containers.tinfoil.dev\n      - dev-vault-b", "      - other.fount.containers.tinfoil.dev\n      - dev-vault-b", "networks.edge.allow"},
		{"attested key", "key: ecdsa-p256", "key: ed25519", "attested-keys[id=mail-tls].key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(dev, c.old) {
				t.Fatalf("dev variant has no %q", c.old)
			}
			_, _, flagged := check(t, prod, strings.Replace(dev, c.old, c.new, 1))
			if len(flagged) == 0 {
				t.Fatal("not flagged")
			}
			if c.want != "" && !strings.Contains(strings.Join(flagged, "\n"), c.want) {
				t.Fatalf("flagged %v, want %s", flagged, c.want)
			}
		})
	}
}

func TestParseRejectsDuplicates(t *testing.T) {
	_, err := parse("containers:\n  - name: a\n    env:\n      - K: \"1\"\n      - K: \"2\"\n")
	if err == nil {
		t.Fatal("a repeated env key parsed")
	}
	_, err = parse("containers:\n  - name: a\n  - name: a\n")
	if err == nil {
		t.Fatal("two containers with one name parsed")
	}
}
