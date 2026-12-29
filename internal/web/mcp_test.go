package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"go-mailer/internal/config"
	"go-mailer/internal/mailer"
	"go-mailer/internal/security"
	"go-mailer/internal/store"
)

const testMCPToken = "test-token-0123456789-0123456789-abc"

func mcpTestServer(t *testing.T, token string, banCount int) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := &config.Config{MailHostname: "mail.example.test", DeliveryMode: config.DeliveryDirect, MCPToken: token}
	lim := security.NewLimiter()
	s, err := New(cfg, st, mailer.New(cfg, st, lim), security.NewGuard(st, lim, banCount, time.Hour), lim, func() (string, error) { return "self-signed", nil })
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

type headerTransport map[string]string

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func mcpPost(t *testing.T, url string, headers map[string]string) int {
	t.Helper()
	c := &http.Client{Transport: headerTransport(headers)}
	res, err := c.Post(url+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestMCPDisabledByDefault(t *testing.T) {
	ts, _ := mcpTestServer(t, "", 0)
	if got := mcpPost(t, ts.URL, map[string]string{"Authorization": "Bearer "}); got != http.StatusNotFound {
		t.Fatalf("got %d, want 404", got)
	}
}

func TestMCPAuth(t *testing.T) {
	ts, _ := mcpTestServer(t, testMCPToken, 2)
	if got := mcpPost(t, ts.URL, map[string]string{"Authorization": "Bearer " + testMCPToken, "Origin": "https://evil.test"}); got != http.StatusForbidden {
		t.Errorf("browser origin: got %d, want 403", got)
	}
	for i, h := range []map[string]string{nil, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer wrong"}} {
		if got := mcpPost(t, ts.URL, h); got != http.StatusUnauthorized {
			t.Errorf("bad token %d: got %d, want 401", i, got)
		}
	}
	// The third failure exceeded the ban count, so even the right token is refused.
	if got := mcpPost(t, ts.URL, map[string]string{"Authorization": "Bearer " + testMCPToken}); got != http.StatusForbidden {
		t.Errorf("banned IP: got %d, want 403", got)
	}
}

func TestMCPTools(t *testing.T) {
	ts, st := mcpTestServer(t, testMCPToken, 0)
	ctx := context.Background()

	const secretBody = "secret-reset-link"
	id, err := st.CreateMessage(ctx, &store.Message{MessageID: "<1@example.test>", APIKeyName: "KVLaw", Source: "api", ClientIP: "203.0.113.9",
		MailFrom: "a@example.test", Subject: "Reset", Raw: []byte("Subject: Reset\r\n\r\n" + secretBody)}, []string{"u@example.org", "v@example.org"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.AddEvent(ctx, store.Event{Kind: "delivery", MessageID: id, Text: "accepted"})
	st.AddEvent(ctx, store.Event{Level: "warn", Kind: "rejected", IP: "203.0.113.9", Text: "rejected api submission: nope"})
	st.AddEvent(ctx, store.Event{Kind: "admin", Text: "admin logged in"})
	pem, err := mailer.GenerateDKIMKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDomain(ctx, "example.test", "gm1", pem); err != nil {
		t.Fatal(err)
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp",
		HTTPClient: &http.Client{Transport: headerTransport{"Authorization": "Bearer " + testMCPToken}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	tools, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 6 {
		t.Errorf("got %d tools, want 6", len(tools.Tools))
	}
	for _, tool := range tools.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
	}

	call := func(name string, args map[string]any, wantErr bool) string {
		t.Helper()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := json.Marshal(res)
		if res.IsError != wantErr {
			t.Fatalf("%s: isError=%v: %s", name, res.IsError, b)
		}
		for _, leak := range []string{secretBody, "PRIVATE KEY", "203.0.113.9"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("%s leaks %q", name, leak)
			}
		}
		return string(b)
	}
	has := func(out, want string) {
		t.Helper()
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}

	has(call("get_status", nil, false), `"messages_24h":1`)
	has(call("search_deliveries", map[string]any{"query": "KVLaw", "limit": 1}, false), `"total":2`)
	has(call("search_deliveries", map[string]any{"status": "failed"}, false), `"deliveries":[]`)
	call("search_deliveries", map[string]any{"status": "bogus"}, true)
	has(call("get_message", map[string]any{"id": id}, false), "accepted")
	has(call("get_message", map[string]any{"id": 999}, true), "not found")
	rej := call("list_rejections", nil, false)
	has(rej, "nope")
	if strings.Contains(rej, "admin logged in") {
		t.Error("list_rejections returns other events")
	}
	has(call("list_domains", nil, false), "example.test")
	has(call("check_domain_dns", map[string]any{"domain": "Example.test"}, false), "gm1._domainkey.example.test")
	call("check_domain_dns", map[string]any{"domain": "other.test"}, true)
}
