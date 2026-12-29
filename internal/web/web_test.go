package web

import (
	"net"
	"strings"
	"testing"
)

func TestOriginAllowed(t *testing.T) {
	list := []string{"https://acme.com", "shop.example.org", "*.acme.io"}
	cases := map[string]bool{
		"https://acme.com":         true,
		"http://acme.com":          false,
		"https://evil.com":         false,
		"https://acme.com.evil.io": false,
		"http://shop.example.org":  true,
		"https://a.b.acme.io":      true,
		"https://acme.io":          false,
		"https://evilacme.io":      false,
	}
	for o, want := range cases {
		if got := originAllowed(o, list); got != want {
			t.Errorf("%s: got %v want %v", o, got, want)
		}
	}
}

func TestMXStatus(t *testing.T) {
	zoho := []*net.MX{{Host: "mx.zoho.eu.", Pref: 10}, {Host: "mx2.zoho.eu.", Pref: 20}}
	notFound := &net.DNSError{IsNotFound: true}
	for name, c := range map[string]struct {
		mxs     []*net.MX
		err     error
		hasHost bool
		want    string
	}{
		"mx":            {zoho, nil, false, "ok"},
		"null mx":       {[]*net.MX{{Host: "."}}, nil, true, "warn"},
		"only a":        {nil, notFound, true, "warn"},
		"nothing":       {nil, notFound, false, "fail"},
		"lookup failed": {nil, &net.DNSError{IsTimeout: true}, false, "warn"},
	} {
		if got := mxStatus(c.mxs, c.err, c.hasHost); got.Status != c.want {
			t.Errorf("%s: got %s (%s), want %s", name, got.Status, got.Detail, c.want)
		}
	}
}

func TestMXRecord(t *testing.T) {
	r := mxRecord("go.example.com", []*net.MX{{Host: "mx.zoho.eu.", Pref: 10}, {Host: "mx2.zoho.eu.", Pref: 20}})
	if r.Name != "go.example.com" || r.Value != "mx.zoho.eu" || r.Priority != "10" || !strings.Contains(r.Note, "mx2.zoho.eu (priority 20)") {
		t.Errorf("unexpected record: %+v", r)
	}
	if r := mxRecord("example.com", nil); r.Value != "<your-mail-provider>" || r.Priority != "" {
		t.Errorf("unexpected placeholder: %+v", r)
	}
}
