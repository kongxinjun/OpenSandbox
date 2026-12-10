package policy

// Hunt-only fuzz targets (copied in by hunt/go/fuzz.sh, removed afterwards).

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func huntRules(spec string) []map[string]any {
	var rules []map[string]any
	for i, part := range strings.Split(spec, "|") {
		if i > 12 {
			break
		}
		action := "allow"
		if strings.HasPrefix(part, "!") {
			action, part = "deny", part[1:]
		}
		rules = append(rules, map[string]any{"action": action, "target": part})
	}
	return rules
}

// The compiled domain index must answer exactly like the documented
// first-match linear scan, for every policy ParsePolicy accepts.
func FuzzDomainIndexVsLinear(f *testing.F) {
	f.Add("*.example.com|!a.example.com|example.com", "a.example.com", true)
	f.Add("!*.Example.COM.|example.com", "x.example.com.", false)
	f.Add("*.|*.com|com", ".com", true)
	f.Add("a.b|*.b|!*.a.b", "x.a.b", false)
	f.Fuzz(func(t *testing.T, spec, domain string, defAllow bool) {
		def := "deny"
		if defAllow {
			def = "allow"
		}
		raw, _ := json.Marshal(map[string]any{"defaultAction": def, "egress": huntRules(spec)})
		p, err := ParsePolicy(string(raw))
		if err != nil {
			return
		}
		got := p.Evaluate(domain)
		q := strings.ToLower(strings.TrimSuffix(domain, "."))
		want := p.DefaultAction
		if a, ok := p.evaluateLinear(q); ok {
			want = a
		}
		if got != want {
			t.Fatalf("policy=%s domain=%q index=%s linear=%s", raw, domain, got, want)
		}
		// A parsed policy must survive its own JSON encoding unchanged.
		enc, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		p2, err := ParsePolicy(string(enc))
		if err != nil {
			t.Fatalf("re-parse of %s failed: %v", enc, err)
		}
		if p2.Evaluate(domain) != got {
			t.Fatalf("round trip changed verdict for %q: %s -> %s (%s)", domain, got, p2.Evaluate(domain), enc)
		}
	})
}

// EvaluateIP must not panic, and an exact deny for an address always wins.
func FuzzEvaluateIP(f *testing.F) {
	f.Add("10.0.0.0/8|!10.1.2.3|::ffff:10.0.0.1", []byte{10, 1, 2, 3})
	f.Fuzz(func(t *testing.T, spec string, ipb []byte) {
		raw, _ := json.Marshal(map[string]any{"defaultAction": "allow", "egress": huntRules(spec)})
		p, err := ParsePolicy(string(raw))
		if err != nil {
			return
		}
		addr, ok := netip.AddrFromSlice(ipb)
		if !ok {
			return
		}
		v := p.EvaluateIP(addr)
		for _, r := range p.Egress {
			if r.Action == ActionDeny && r.targetKind == targetIP && r.ip.Unmap() == addr.Unmap() && v != ActionDeny {
				t.Fatalf("explicit deny %s ignored for %s: %s", r.Target, addr, v)
			}
		}
	})
}
