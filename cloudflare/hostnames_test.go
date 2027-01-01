package cloudflare_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	dns "github.com/hyz-is/arandu-dns"
	"github.com/hyz-is/arandu-dns/cloudflare"
)

const (
	hostnameID    = "0d89c70d-ad9f-4843-b99f-6cc0252067e9"
	hostnamesPath = "/zones/" + zoneID + "/custom_hostnames"
	hostnamePath  = hostnamesPath + "/" + hostnameID
)

func (s *server) hostnames(t *testing.T) *cloudflare.CustomHostnames {
	t.Helper()
	h, err := cloudflare.NewCustomHostnames(secret, zoneID, cloudflare.WithBaseURL(s.URL))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCreateAsksForOneNameWithACertificateValidatedByHTTP(t *testing.T) {
	t.Parallel()
	s := newServer(t, map[string]reply{"POST " + hostnamesPath: {201, "hostname_pending.json"}})
	got, err := s.hostnames(t).Create(context.Background(), " Links.Customer.net. ")
	if err != nil {
		t.Fatal(err)
	}
	asked := s.asked[0]
	ssl, _ := asked.body["ssl"].(map[string]any)
	if asked.body["hostname"] != "links.customer.net" || ssl["method"] != "http" || ssl["type"] != "dv" || asked.auth != "Bearer "+secret {
		t.Errorf("asked %+v", asked)
	}
	if got.ID != hostnameID || got.Hostname != "links.customer.net" || got.Status != "pending" || got.CertificateStatus != "pending_validation" || got.Ready() {
		t.Errorf("created = %+v", got)
	}
	if text := strings.Join(got.Problems, "|"); text != "custom hostname does not CNAME to this zone.|SERVFAIL looking up CAA for links.customer.net" {
		t.Errorf("problems = %q", text)
	}
}

func TestCreateRefusesAnEmptyNameAndAWildcardWithoutCalling(t *testing.T) {
	t.Parallel()
	s := newServer(t, nil)
	for _, name := range []string{"", "  ", "*.customer.net"} {
		if _, err := s.hostnames(t).Create(context.Background(), name); !errors.Is(err, dns.ErrInvalid) {
			t.Errorf("Create(%q) = %v, want ErrInvalid", name, err)
		}
	}
	if len(s.asked) != 0 {
		t.Errorf("the API was asked %d times", len(s.asked))
	}
}

func TestAHostnameIsReadyOnlyWithItsNameAndItsCertificateActive(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		status, certificate string
		ready               bool
	}{
		{"active", "active", true}, {"active_redeploying", "active", true},
		{"pending", "active", false}, {"active", "pending_deployment", false}, {"moved", "active", false}, {"", "", false},
	} {
		if got := (cloudflare.CustomHostname{Status: c.status, CertificateStatus: c.certificate}).Ready(); got != c.ready {
			t.Errorf("%s with a certificate %s: ready %v", c.status, c.certificate, got)
		}
	}
	s := newServer(t, map[string]reply{"GET " + hostnamePath: {200, "hostname_active.json"}})
	got, err := s.hostnames(t).Get(context.Background(), hostnameID)
	if err != nil || !got.Ready() {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestFindAsksByTheExactName(t *testing.T) {
	t.Parallel()
	s := newServer(t, map[string]reply{"GET " + hostnamesPath: {200, "hostname_list.json"}})
	got, err := s.hostnames(t).Find(context.Background(), "LINKS.customer.net")
	if err != nil || got.ID != hostnameID {
		t.Fatalf("found %+v, %v", got, err)
	}
	if s.asked[0].query.Get("hostname.exact") != "links.customer.net" {
		t.Errorf("query = %v", s.asked[0].query)
	}
	none := newServer(t, map[string]reply{"GET " + hostnamesPath: {200, "hostname_list_none.json"}})
	if _, err := none.hostnames(t).Find(context.Background(), "links.customer.net"); !errors.Is(err, cloudflare.ErrHostnameNotFound) {
		t.Errorf("err = %v, want ErrHostnameNotFound", err)
	}
}

func TestRecheckSendsBackTheCertificateSettingsItRead(t *testing.T) {
	t.Parallel()
	s := newServer(t, map[string]reply{"GET " + hostnamePath: {200, "hostname_pending.json"}, "PATCH " + hostnamePath: {202, "hostname_pending.json"}})
	if _, err := s.hostnames(t).Recheck(context.Background(), hostnameID); err != nil {
		t.Fatal(err)
	}
	ssl, _ := s.asked[1].body["ssl"].(map[string]any)
	settings, _ := ssl["settings"].(map[string]any)
	if ssl["method"] != "http" || ssl["type"] != "dv" || settings["min_tls_version"] != "1.2" || len(s.asked[1].body) != 1 {
		t.Errorf("edited with %+v", s.asked[1].body)
	}
}

func TestDeleteRemovesByID(t *testing.T) {
	t.Parallel()
	// The documented answer has the ID alone; the envelope of every other call is
	// as good. An answer that names an error is a failure whatever its status.
	for file, removed := range map[string]bool{"hostname_deleted.json": true, "hostname_deleted_envelope.json": true, "hostname_refused.json": false} {
		s := newServer(t, map[string]reply{"DELETE " + hostnamePath: {200, file}})
		if err := s.hostnames(t).Delete(context.Background(), hostnameID); (err == nil) != removed || len(s.asked) != 1 {
			t.Errorf("%s: %v, %d calls", file, err, len(s.asked))
		}
	}
	s := newServer(t, nil)
	if err := s.hostnames(t).Delete(context.Background(), ""); err == nil || len(s.asked) != 0 {
		t.Errorf("an empty ID reached the API: %v, %d calls", err, len(s.asked))
	}
}

func TestTheHostnameErrorsSayWhatHappenedAndNeverTheToken(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		status int
		file   string
		want   error
	}{
		{409, "hostname_duplicate.json", cloudflare.ErrHostnameExists},
		{404, "hostname_missing.json", cloudflare.ErrHostnameNotFound},
		{403, "hostname_no_quota.json", cloudflare.ErrHostnameQuota},
		{401, "hostname_not_saas.json", cloudflare.ErrHostnameQuota},
		{403, "error_forbidden.json", dns.ErrForbidden},
	} {
		s := newServer(t, map[string]reply{"POST " + hostnamesPath: {c.status, c.file}, "DELETE " + hostnamePath: {c.status, c.file}})
		_, created := s.hostnames(t).Create(context.Background(), "links.customer.net")
		for _, err := range []error{created, s.hostnames(t).Delete(context.Background(), hostnameID)} {
			if !errors.Is(err, c.want) || strings.Contains(err.Error(), secret) {
				t.Errorf("%s: err = %v, want %v", c.file, err, c.want)
			}
		}
	}
}

func TestCustomHostnamesNeedATokenAndAZone(t *testing.T) {
	t.Parallel()
	if _, err := cloudflare.NewCustomHostnames("", zoneID); err == nil {
		t.Error("an empty token was accepted")
	}
	if _, err := cloudflare.NewCustomHostnames(secret, " "); err == nil {
		t.Error("an empty zone was accepted")
	}
}
