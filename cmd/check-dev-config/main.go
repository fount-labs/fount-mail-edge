// Command check-dev-config compares the dev edge's tinfoil-config.yml with
// prod's and fails on any difference outside the settings a dev edge must
// change: its names, buckets, vaults, keys, pins and relay. Everything else,
// the image digest included, must match, so the dev edge runs and measures
// what prod will.
//
//	go run ./cmd/check-dev-config ../fount-mail-edge-dev/tinfoil-config.yml
//	go run ./cmd/check-dev-config -prod tinfoil-config.yml dev.yml
//
// It reads the subset of YAML that tinfoil-config.yml uses (block maps, lists of
// scalars, lists of maps keyed by name or id, single-key env items, and flow
// values kept as text). Comments are ignored.
package main

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
)

// allowedEnv are the env settings whose values may differ, in any container.
var allowedEnv = map[string]bool{
	"MAIL_DOMAIN":               true,
	"MAIL_HOSTNAMES":            true,
	"BOOT_HOSTNAME_DOMAIN":      true,
	"EGRESS_ROUTES":             true,
	"VAULT_HOSTS":               true,
	"KEYSET_COMMITMENT":         true,
	"SEND_KEYSET_COMMITMENT":    true,
	"ENTITLEMENT_VERIFY_KEY":    true,
	"OPERATOR_KEY":              true,
	"COORDINATOR_AUTHORITY_KEY": true,
	"GATEWAY_CLIENT_PINS":       true,
	"SEND_RELAY_ADDR":           true,
	"SEND_RELAY_PINS":           true,
	"SEND_EHLO_NAME":            true,
	"DKIM_SELECTOR":             true,
	"RECOVERY_RP_ID":            true,
}

// allowedEnvPrefix covers the buckets and their region.
const allowedEnvPrefix = "S3_"

// hostLists are egress allowlists, where only the vault and relay hosts may differ.
var hostLists = map[string]bool{
	"networks.edge.allow":    true,
	"networks.sendout.allow": true,
}

func main() {
	prod := flag.String("prod", "tinfoil-config.yml", "prod tinfoil-config.yml")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: check-dev-config [-prod tinfoil-config.yml] <dev tinfoil-config.yml>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	allowed, same, flagged, err := compareFiles(*prod, flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-dev-config:", err)
		os.Exit(2)
	}
	for _, line := range allowed {
		fmt.Println("allowed ", line)
	}
	for _, line := range same {
		fmt.Println("same    ", line, "(still prod's; check it)")
	}
	for _, line := range flagged {
		fmt.Println("FLAGGED ", line)
	}
	if len(flagged) > 0 {
		fmt.Fprintf(os.Stderr, "%d difference(s) outside the dev allowlist\n", len(flagged))
		os.Exit(1)
	}
	fmt.Println("ok: the dev config differs from prod only in allowed settings")
}

func compareFiles(prodPath, devPath string) (allowed, same, flagged []string, err error) {
	read := func(path string) (*config, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		c, err := parse(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return c, nil
	}
	p, err := read(prodPath)
	if err != nil {
		return nil, nil, nil, err
	}
	d, err := read(devPath)
	if err != nil {
		return nil, nil, nil, err
	}
	allowed, same, flagged = compare(p, d)
	return allowed, same, flagged, nil
}

// config is a flattened tinfoil-config.yml: scalar paths, and lists of scalars.
type config struct {
	scalars map[string]string
	lists   map[string][]string
}

type frame struct {
	indent int
	path   string
}

func parse(text string) (*config, error) {
	c := &config{scalars: map[string]string{}, lists: map[string][]string{}}
	var stack []frame
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(stripComment(raw), " \t")
		body := strings.TrimLeft(line, " ")
		if body == "" {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			return nil, fmt.Errorf("line %d: tab indentation", n+1)
		}
		indent := len(line) - len(body)
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		parent := ""
		if len(stack) > 0 {
			parent = stack[len(stack)-1].path
		}
		set := func(path, v string) error {
			if _, dup := c.scalars[path]; dup {
				return fmt.Errorf("line %d: %s set twice", n+1, path)
			}
			if _, dup := c.lists[path]; dup {
				return fmt.Errorf("line %d: %s is a list and a value", n+1, path)
			}
			c.scalars[path] = v
			return nil
		}

		if item, ok := strings.CutPrefix(body, "- "); ok {
			k, v, isMap := splitKey(item)
			switch {
			case !isMap:
				if _, dup := c.scalars[parent]; dup {
					return nil, fmt.Errorf("line %d: %s is a list and a value", n+1, parent)
				}
				c.lists[parent] = append(c.lists[parent], item)
			case k == "name" || k == "id":
				// A list of maps keyed by its first field. Its other fields sit
				// two columns right of the dash.
				path := fmt.Sprintf("%s[%s=%s]", parent, k, v)
				if _, dup := c.scalars[path+"."+k]; dup {
					return nil, fmt.Errorf("line %d: two %s entries", n+1, path)
				}
				c.scalars[path+"."+k] = v
				stack = append(stack, frame{indent, path})
			case v == "":
				stack = append(stack, frame{indent, join(parent, k)})
			default:
				// Single-key items such as env's `- NAME: "value"`.
				if err := set(join(parent, k), v); err != nil {
					return nil, err
				}
				stack = append(stack, frame{indent, join(parent, k)})
			}
			continue
		}

		k, v, ok := splitKey(body)
		if !ok {
			return nil, fmt.Errorf("line %d: not a key, list item or comment: %q", n+1, body)
		}
		path := join(parent, k)
		if v == "" {
			stack = append(stack, frame{indent, path})
			continue
		}
		if v == ">" || v == "|" || strings.HasPrefix(v, ">") || strings.HasPrefix(v, "|") {
			return nil, fmt.Errorf("line %d: block scalars aren't supported", n+1)
		}
		if err := set(path, v); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// splitKey splits `key: value`, outside quotes and brackets.
func splitKey(s string) (k, v string, ok bool) {
	if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{") {
		return "", "", false
	}
	i := strings.Index(s, ": ")
	if i < 0 {
		if strings.HasSuffix(s, ":") {
			return s[:len(s)-1], "", true
		}
		return "", "", false
	}
	return s[:i], strings.TrimSpace(s[i+2:]), true
}

// stripComment drops a `#` comment that starts a line or follows a space,
// outside quotes.
func stripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i]
		}
	}
	return s
}

func join(parent, k string) string {
	if parent == "" {
		return k
	}
	return parent + "." + k
}

// envKey is the env key a path ends in, or "" if it isn't a container env path.
func envKey(path string) string {
	if !strings.HasPrefix(path, "containers[") {
		return ""
	}
	_, k, ok := strings.Cut(path, "].env.")
	if !ok || strings.Contains(k, ".") {
		return ""
	}
	return k
}

// mustDiffer are allowed settings that a dev edge left at prod's value is
// probably pointing at prod with: names, buckets, vaults, and the keys and pins
// those vaults and gateways hold.
func mustDiffer(path string) bool {
	k := envKey(path)
	return allowedToDiffer(path) && k != "S3_REGION" && k != "COORDINATOR_AUTHORITY_KEY" && k != "RECOVERY_RP_ID"
}

func allowedToDiffer(path string) bool {
	k := envKey(path)
	return allowedEnv[k] || strings.HasPrefix(k, allowedEnvPrefix)
}

// variableHosts are the hosts a config may list differently in its egress
// allowlists: its vaults and its relay.
func (c *config) variableHosts() map[string]bool {
	hosts := map[string]bool{}
	for path, v := range c.scalars {
		switch envKey(path) {
		case "VAULT_HOSTS":
			for _, h := range strings.Split(unquote(v), ",") {
				hosts[strings.TrimSpace(h)] = true
			}
		case "SEND_RELAY_ADDR":
			h := unquote(v)
			if i := strings.LastIndex(h, ":"); i >= 0 {
				h = h[:i]
			}
			hosts[h] = true
		}
	}
	return hosts
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

func compare(p, d *config) (allowed, same, flagged []string) {
	for _, path := range union(p.scalars, d.scalars) {
		pv, inP := p.scalars[path]
		dv, inD := d.scalars[path]
		switch {
		case !inD:
			flagged = append(flagged, fmt.Sprintf("%s: only in prod (%s)", path, pv))
		case !inP:
			flagged = append(flagged, fmt.Sprintf("%s: only in dev (%s)", path, dv))
		case pv == dv:
			if mustDiffer(path) {
				same = append(same, fmt.Sprintf("%s: %s", path, pv))
			}
		case allowedToDiffer(path):
			allowed = append(allowed, fmt.Sprintf("%s: %s -> %s", path, pv, dv))
		default:
			flagged = append(flagged, fmt.Sprintf("%s: %s -> %s", path, pv, dv))
		}
	}

	pHosts, dHosts := p.variableHosts(), d.variableHosts()
	for _, path := range union(p.lists, d.lists) {
		pl, inP := p.lists[path]
		dl, inD := d.lists[path]
		switch {
		case !inD:
			flagged = append(flagged, fmt.Sprintf("%s: list only in prod", path))
			continue
		case !inP:
			flagged = append(flagged, fmt.Sprintf("%s: list only in dev", path))
			continue
		}
		onlyP, onlyD := setDiff(pl, dl), setDiff(dl, pl)
		if len(pl) != len(dl) || len(onlyP)+len(onlyD) > 0 {
			if !hostLists[path] {
				flagged = append(flagged, fmt.Sprintf("%s: prod has %v, dev has %v", path, pl, dl))
				continue
			}
			ok := len(pl) == len(dl)
			for _, h := range onlyP {
				ok = ok && pHosts[unquote(h)]
			}
			for _, h := range onlyD {
				ok = ok && dHosts[unquote(h)]
			}
			line := fmt.Sprintf("%s: -%v +%v", path, onlyP, onlyD)
			if ok {
				allowed = append(allowed, line)
			} else {
				flagged = append(flagged, line+" (only each config's VAULT_HOSTS and SEND_RELAY_ADDR hosts may differ)")
			}
		}
	}
	return allowed, same, flagged
}

func union[V any](a, b map[string]V) []string {
	var keys []string
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// setDiff is the items of a that b lacks.
func setDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}
