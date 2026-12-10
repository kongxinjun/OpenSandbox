package proxy

// Hunt-only fuzz: route parsers must not panic and must never return an
// empty sandbox id or an out-of-range port for an accepted route.

import "testing"

func FuzzRouteParsers(f *testing.F) {
	f.Add("sbx-1-8080.example.com", "/sbx-1/8080/abc/def")
	f.Add("https://a-b-c-44772-zz-sig.x", "/a/1/2/3/4/5")
	f.Add("-80", "//80/")
	f.Fuzz(func(t *testing.T, host, path string) {
		for _, r := range []func() (parsedRoute, error){
			func() (parsedRoute, error) { return parseHostRoute(host) },
			func() (parsedRoute, error) { return parseURIRoute(path) },
		} {
			route, err := r()
			if err != nil {
				continue
			}
			if route.sandboxID == "" || route.port < 1 || route.port > 65535 {
				t.Fatalf("host=%q path=%q accepted bad route %+v", host, path, route)
			}
		}
	})
}
