package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	dns "github.com/hyz-is/arandu-dns"
)

// The errors a custom hostname call answers with, besides the ones every call
// of the package does (dns.ErrUnauthorized, dns.ErrForbidden, dns.ErrRateLimited).
var (
	// ErrHostnameExists is a hostname the zone already has: Find answers it.
	ErrHostnameExists = errors.New("cloudflare: the zone already has this custom hostname")
	// ErrHostnameNotFound is a custom hostname the zone does not have. Cloudflare
	// removes by itself one that was not validated in seven days, and one whose DNS
	// has pointed elsewhere for seven days.
	ErrHostnameNotFound = errors.New("cloudflare: the zone has no such custom hostname")
	// ErrHostnameQuota is a zone where Cloudflare for SaaS is not turned on, or that
	// reached the most custom hostnames it may have.
	ErrHostnameQuota = errors.New("cloudflare: the zone may not have another custom hostname")
)

// CustomHostname is a name of a customer's domain that a zone of the service
// answers for (Cloudflare for SaaS), with the two things that have to be true
// before it serves HTTPS.
type CustomHostname struct {
	ID, Hostname string
	// Status is the activation of the hostname: "active" once its DNS points at the
	// zone. CertificateStatus is its certificate's: "active" once it is deployed.
	Status, CertificateStatus string
	// Problems is what Cloudflare says stands in the way, in its own words.
	Problems []string
}

// Ready says the hostname answers over HTTPS: it is validated and its
// certificate is deployed. A hostname whose configuration is being deployed again
// ("active_redeploying") is serving.
func (h CustomHostname) Ready() bool {
	return (h.Status == "active" || h.Status == "active_redeploying") && h.CertificateStatus == "active"
}

// CustomHostnames manages the custom hostnames of one zone, the service's own.
//
// The credential is the service's, never a customer's: an API token with the
// permission Zone, SSL and Certificates, Edit, restricted to the zone.
type CustomHostnames struct {
	api  *Provider
	zone string
}

// NewCustomHostnames returns the manager of the custom hostnames of a zone, by
// its ID. The options are the ones of New.
func NewCustomHostnames(token, zoneID string, options ...Option) (*CustomHostnames, error) {
	api, err := New(token, options...)
	if err != nil {
		return nil, err
	}
	zoneID = strings.TrimSpace(zoneID)
	if zoneID == "" {
		return nil, errors.New("cloudflare: custom hostnames need the ID of the zone")
	}
	return &CustomHostnames{api: api, zone: zoneID}, nil
}

type apiHostname struct {
	ID                 string   `json:"id"`
	Hostname           string   `json:"hostname"`
	Status             string   `json:"status"`
	VerificationErrors []string `json:"verification_errors"`
	SSL                struct {
		Status           string          `json:"status"`
		Method           string          `json:"method"`
		Type             string          `json:"type"`
		Settings         json.RawMessage `json:"settings"`
		ValidationErrors []apiMessage    `json:"validation_errors"`
	} `json:"ssl"`
}

// apiHostnameSSL is the ssl object of a create or an edit.
type apiHostnameSSL struct {
	Method   string          `json:"method"`
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings,omitempty"`
}

func (h apiHostname) public() CustomHostname {
	out := CustomHostname{
		ID: h.ID, Hostname: strings.ToLower(h.Hostname), Status: h.Status, CertificateStatus: h.SSL.Status,
		Problems: append([]string(nil), h.VerificationErrors...),
	}
	for _, m := range h.SSL.ValidationErrors {
		if m.Message != "" {
			out.Problems = append(out.Problems, m.Message)
		}
	}
	return out
}

func (c *CustomHostnames) path(id string) string {
	path := "/zones/" + url.PathEscape(c.zone) + "/custom_hostnames"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	return path
}

// Create asks for a hostname with a domain-validated certificate. The validation
// is by HTTP and Cloudflare answers it itself, so the customer publishes one
// record, the CNAME to the zone, and nothing else. A hostname the zone already
// has is ErrHostnameExists.
func (c *CustomHostnames) Create(ctx context.Context, hostname string) (CustomHostname, error) {
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if hostname == "" || strings.Contains(hostname, "*") {
		return CustomHostname{}, fmt.Errorf("%w: a custom hostname is one full name", dns.ErrInvalid)
	}
	body := map[string]any{"hostname": hostname, "ssl": apiHostnameSSL{Method: "http", Type: "dv"}}
	var created apiHostname
	if _, err := c.api.do(ctx, http.MethodPost, c.path(""), nil, body, &created); err != nil {
		return CustomHostname{}, hostnameError(err)
	}
	return created.public(), nil
}

// Get reads a hostname by its ID.
func (c *CustomHostnames) Get(ctx context.Context, id string) (CustomHostname, error) {
	found, err := c.read(ctx, id)
	if err != nil {
		return CustomHostname{}, err
	}
	return found.public(), nil
}

func (c *CustomHostnames) read(ctx context.Context, id string) (apiHostname, error) {
	if id == "" {
		return apiHostname{}, errors.New("cloudflare: a custom hostname is read by its ID")
	}
	var found apiHostname
	if _, err := c.api.do(ctx, http.MethodGet, c.path(id), nil, nil, &found); err != nil {
		return apiHostname{}, hostnameError(err)
	}
	return found, nil
}

// Find reads a hostname by its name, or answers ErrHostnameNotFound.
func (c *CustomHostnames) Find(ctx context.Context, hostname string) (CustomHostname, error) {
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	var found []apiHostname
	if _, err := c.api.do(ctx, http.MethodGet, c.path(""), url.Values{"hostname.exact": {hostname}}, nil, &found); err != nil {
		return CustomHostname{}, hostnameError(err)
	}
	for _, h := range found {
		if strings.EqualFold(h.Hostname, hostname) {
			return h.public(), nil
		}
	}
	return CustomHostname{}, ErrHostnameNotFound
}

// Recheck asks Cloudflare to validate the hostname and its certificate now. The
// attempts it makes by itself grow up to four hours apart, so this is for the
// moment the customer's CNAME appeared. It sends back the certificate settings the
// hostname has, which is what makes the edit change nothing else.
func (c *CustomHostnames) Recheck(ctx context.Context, id string) (CustomHostname, error) {
	current, err := c.read(ctx, id)
	if err != nil {
		return CustomHostname{}, err
	}
	ssl := apiHostnameSSL{Method: current.SSL.Method, Type: current.SSL.Type, Settings: current.SSL.Settings}
	if ssl.Method == "" {
		ssl.Method = "http"
	}
	if ssl.Type == "" {
		ssl.Type = "dv"
	}
	if string(ssl.Settings) == "null" {
		ssl.Settings = nil
	}
	var edited apiHostname
	if _, err := c.api.do(ctx, http.MethodPatch, c.path(id), nil, map[string]any{"ssl": ssl}, &edited); err != nil {
		return CustomHostname{}, hostnameError(err)
	}
	return edited.public(), nil
}

// Delete removes a hostname and its certificate. One that is already gone is
// ErrHostnameNotFound.
func (c *CustomHostnames) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("cloudflare: a custom hostname is removed by its ID")
	}
	_, err := c.api.do(ctx, http.MethodDelete, c.path(id), nil, nil, nil)
	// The documented answer is {"id": "..."} alone, without the "success" of every
	// other call: a 2xx that names no error did remove it.
	var e *dns.ProviderError
	if errors.As(err, &e) && e.Status >= 200 && e.Status < 300 && len(e.Codes) == 0 && len(e.Messages) == 0 {
		return nil
	}
	return hostnameError(err)
}

// The API codes of the custom hostname calls.
const (
	codeNoHostnameQuota      = 1404
	codeHostnameQuotaReached = 1405
	codeDuplicateHostname    = 1406
	codeHostnameNotFound     = 1436
	codeNotSaaS              = 1456
)

// hostnameError gives an API error the sentinel its code means here. The quota
// codes come with 401 and 403, which elsewhere are the credential's.
func hostnameError(err error) error {
	var e *dns.ProviderError
	if !errors.As(err, &e) {
		return err
	}
	for _, code := range e.Codes {
		switch code {
		case codeNoHostnameQuota, codeHostnameQuotaReached, codeNotSaaS:
			e.Err = ErrHostnameQuota
			return e
		case codeDuplicateHostname:
			e.Err = ErrHostnameExists
			return e
		case codeHostnameNotFound:
			e.Err = ErrHostnameNotFound
			return e
		}
	}
	return e
}
