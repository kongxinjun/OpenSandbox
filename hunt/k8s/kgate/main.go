// kgate: fault-injecting reverse proxy in front of the kind API server.
//
// Plain HTTP in, mTLS out (client cert/key + CA from the kind kubeconfig), so
// the server and the controller point their kubeconfig at http://kgate:6444
// and every API call (watches included) passes through here.
//
// Control API (same port):
//
//	POST   /__hunt/rules    {"method":"PATCH","path":"batchsandboxes","action":"error","status":500,"count":3,"prob":1,"agent":"python"}
//	                        actions: error | delay (delayMs) | close (drop the connection) | hold (until release)
//	DELETE /__hunt/rules    clear rules and release holds
//	POST   /__hunt/release  release held requests
//	POST   /__hunt/cut      close every in-flight request (watches too)
//	GET    /__hunt/log      recent requests "agent method path status"
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type rule struct {
	Method  string  `json:"method"`
	Path    string  `json:"path"`
	Agent   string  `json:"agent"`
	Action  string  `json:"action"`
	Status  int     `json:"status"`
	DelayMs int     `json:"delayMs"`
	Count   int     `json:"count"`
	Prob    float64 `json:"prob"`
	Watch   bool    `json:"watch"`
	re      *regexp.Regexp
	hits    int
}

type gate struct {
	mu      sync.Mutex
	rules   []*rule
	release chan struct{}
	epoch   context.Context
	cancel  context.CancelFunc
	recent  []string
}

func (g *gate) match(r *http.Request) *rule {
	g.mu.Lock()
	defer g.mu.Unlock()
	watch := r.URL.Query().Get("watch") == "true" || r.URL.Query().Get("watch") == "1"
	for _, ru := range g.rules {
		if ru.Count == 0 {
			continue
		}
		if ru.Method != "" && !strings.EqualFold(ru.Method, r.Method) {
			continue
		}
		if watch && !ru.Watch {
			continue
		}
		if ru.Agent != "" && !strings.Contains(strings.ToLower(r.UserAgent()), strings.ToLower(ru.Agent)) {
			continue
		}
		if ru.re != nil && !ru.re.MatchString(r.URL.Path) {
			continue
		}
		if ru.Prob > 0 && ru.Prob < 1 && rand.Float64() >= ru.Prob {
			continue
		}
		if ru.Count > 0 {
			ru.Count--
		}
		ru.hits++
		return ru
	}
	return nil
}

func (g *gate) note(s string) {
	g.mu.Lock()
	g.recent = append(g.recent, s)
	if len(g.recent) > 2000 {
		g.recent = g.recent[len(g.recent)-2000:]
	}
	g.mu.Unlock()
}

func main() {
	listen := flag.String("listen", ":6444", "listen address")
	upstream := flag.String("upstream", "https://osb-hunt-control-plane:6443", "API server")
	dir := flag.String("certs", "/certs", "dir with ca.crt client.crt client.key")
	flag.Parse()
	ca, err := os.ReadFile(*dir + "/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	cert, err := tls.LoadX509KeyPair(*dir+"/client.crt", *dir+"/client.key")
	if err != nil {
		log.Fatal(err)
	}
	up, _ := url.Parse(*upstream)
	g := &gate{release: make(chan struct{})}
	g.epoch, g.cancel = context.WithCancel(context.Background())
	rp := httputil.NewSingleHostReverseProxy(up)
	rp.FlushInterval = -1
	rp.Transport = &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: up.Hostname()},
		ForceAttemptHTTP2:   false,
		MaxIdleConnsPerHost: 256,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/__hunt/rules", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var ru rule
			if err := json.NewDecoder(r.Body).Decode(&ru); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if ru.Path != "" {
				ru.re = regexp.MustCompile(ru.Path)
			}
			if ru.Count == 0 {
				ru.Count = -1
			}
			g.mu.Lock()
			g.rules = append(g.rules, &ru)
			g.mu.Unlock()
		case http.MethodDelete:
			g.mu.Lock()
			g.rules = nil
			close(g.release)
			g.release = make(chan struct{})
			g.mu.Unlock()
		case http.MethodGet:
			g.mu.Lock()
			json.NewEncoder(w).Encode(g.rules)
			g.mu.Unlock()
		}
	})
	mux.HandleFunc("/__hunt/release", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		close(g.release)
		g.release = make(chan struct{})
		g.mu.Unlock()
	})
	mux.HandleFunc("/__hunt/cut", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.cancel()
		g.epoch, g.cancel = context.WithCancel(context.Background())
		g.mu.Unlock()
	})
	mux.HandleFunc("/__hunt/log", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		fmt.Fprintln(w, strings.Join(g.recent, "\n"))
		g.mu.Unlock()
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		ru := g.match(r)
		agent := r.UserAgent()
		if i := strings.IndexByte(agent, '/'); i > 0 {
			agent = agent[:i]
		}
		if ru != nil {
			g.note(fmt.Sprintf("%s %s %s %s -> %s", time.Now().Format("15:04:05.000"), agent, r.Method, r.URL.RequestURI(), ru.Action))
			switch ru.Action {
			case "error":
				st := ru.Status
				if st == 0 {
					st = 500
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(st)
				fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"kgate injected %d","reason":"InternalError","code":%d}`, st, st)
				return
			case "delay":
				time.Sleep(time.Duration(ru.DelayMs) * time.Millisecond)
			case "close":
				if hj, ok := w.(http.Hijacker); ok {
					c, _, _ := hj.Hijack()
					c.Close()
					return
				}
			case "hold":
				g.mu.Lock()
				ch := g.release
				g.mu.Unlock()
				select {
				case <-ch:
				case <-r.Context().Done():
					return
				}
			}
		}
		g.mu.Lock()
		ep := g.epoch
		g.mu.Unlock()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-ep.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		rp.ServeHTTP(w, r.WithContext(ctx))
	})
	log.Printf("kgate %s -> %s", *listen, *upstream)
	log.Fatal(http.ListenAndServe(*listen, mux))
}
