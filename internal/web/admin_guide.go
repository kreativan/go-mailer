package web

import (
	"errors"
	"net/http"
	"sync"

	"go-mailer/internal/config"
	"go-mailer/internal/store"
)

// guideDomain is one sending domain with the DNS records it needs.
type guideDomain struct {
	Domain  *store.Domain
	Records []DNSRecord
}

// guidePage is a single "how do I use this" page: DNS, HTTP API, SMTP,
// website forms and MCP, filled in with this server's real hostname and domains.
func (s *Server) guidePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	domains, err := s.st.ListDomains(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	// Each domain needs a DNS lookup, so do them in parallel.
	gds := make([]guideDomain, len(domains))
	errs := make([]error, len(domains))
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Go(func() {
			gds[i].Domain = d
			gds[i].Records, errs[i] = s.domainRecords(ctx, d)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		s.serverError(w, err)
		return
	}
	ex := "example.com"
	if len(domains) > 0 {
		ex = domains[0].Name
	}
	tlsMode, _ := s.tlsStatus()
	s.render(w, r, "guide", map[string]any{
		"Domains":    gds,
		"Example":    ex,
		"Cfg":        s.cfg,
		"BaseURL":    s.cfg.BaseURL.String(),
		"Host":       checkHost(ctx, s.cfg.MailHostname),
		"Direct":     s.cfg.DeliveryMode != config.DeliveryRelay,
		"MCPOn":      s.cfg.MCPToken != "",
		"SelfSigned": tlsMode == "self-signed",
	})
}
