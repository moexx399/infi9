package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Project types infi9 understands.
const (
	ProjectSecretManager = "secret-manager"
	ProjectCertManager   = "cert-manager"
	ProjectPAM           = "pam"
)

// SupportedProjectType reports whether infi9 has views for a project type.
// An empty type comes from old servers that only had secret projects.
func SupportedProjectType(t string) bool {
	switch t {
	case "", ProjectSecretManager, ProjectCertManager, ProjectPAM, ProjectKMS, ProjectSecretScanning:
		return true
	}
	return false
}

// Certificate is a certificate in a Certificate Manager project. It never
// includes the private key; infi9 has no call that reads one.
type Certificate struct {
	ID                 string    `json:"id"`
	CommonName         string    `json:"commonName"`
	FriendlyName       string    `json:"friendlyName"`
	Status             string    `json:"status"`
	SerialNumber       string    `json:"serialNumber"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	RevokedAt          time.Time `json:"revokedAt"`
	AltNames           string    `json:"altNames"`
	KeyUsages          []string  `json:"keyUsages"`
	ExtendedKeyUsages  []string  `json:"extendedKeyUsages"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	CAID               string    `json:"caId"`
	CAName             string    `json:"caName"`
	ProfileID          string    `json:"profileId"`
	ProfileName        string    `json:"profileName"`
	ApplicationID      string    `json:"applicationId"`
	ApplicationName    string    `json:"applicationName"`
	Source             string    `json:"source"`
	EnrollmentType     string    `json:"enrollmentType"`
	FingerprintSHA256  string    `json:"fingerprintSha256"`
	FingerprintSHA1    string    `json:"fingerprintSha1"`
	Fingerprints       *struct {
		SHA256 string `json:"sha256"`
		SHA1   string `json:"sha1"`
	} `json:"fingerprints"`
	IsCA            bool      `json:"isCA"`
	HasPrivateKey   bool      `json:"hasPrivateKey"`
	RenewBeforeDays int       `json:"renewBeforeDays"`
	RenewalError    string    `json:"renewalError"`
	SubjectOrg      string    `json:"subjectOrganization"`
	SubjectOU       string    `json:"subjectOrganizationalUnit"`
	SubjectCountry  string    `json:"subjectCountry"`
	SubjectState    string    `json:"subjectState"`
	SubjectLocality string    `json:"subjectLocality"`
	RenewedByID     string    `json:"renewedByCertificateId"`
	RenewedFromID   string    `json:"renewedFromCertificateId"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// SHA256 returns the SHA-256 fingerprint from whichever field the server set.
func (c Certificate) SHA256() string {
	if c.FingerprintSHA256 == "" && c.Fingerprints != nil {
		return c.Fingerprints.SHA256
	}
	return c.FingerprintSHA256
}

// CertificatePEM is the public certificate body and its chain.
type CertificatePEM struct {
	Certificate      string `json:"certificate"`
	CertificateChain string `json:"certificateChain"`
	SerialNumber     string `json:"serialNumber"`
}

// CA is a certificate authority in a Certificate Manager project.
type CA struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	FriendlyName         string    `json:"friendlyName"`
	CommonName           string    `json:"commonName"`
	Type                 string    `json:"type"`
	Status               string    `json:"status"`
	KeyAlgorithm         string    `json:"keyAlgorithm"`
	DN                   string    `json:"dn"`
	SerialNumber         string    `json:"serialNumber"`
	ParentCAID           string    `json:"parentCaId"`
	MaxPathLength        int       `json:"maxPathLength"`
	EnableDirectIssuance bool      `json:"enableDirectIssuance"`
	NotBefore            time.Time `json:"notBefore"`
	NotAfter             time.Time `json:"notAfter"`
	CreatedAt            time.Time `json:"createdAt"`
}

// CertProfile is a certificate profile (issuance policy + enrollment).
type CertProfile struct {
	ID                   string              `json:"id"`
	Slug                 string              `json:"slug"`
	Description          string              `json:"description"`
	EnrollmentType       string              `json:"enrollmentType"`
	IssuerType           string              `json:"issuerType"`
	CAID                 string              `json:"caId"`
	CertificateAuthority *CertProfileCA      `json:"certificateAuthority"`
	Metrics              *CertProfileMetrics `json:"metrics"`
	CreatedAt            time.Time           `json:"createdAt"`
}

// CertApplication groups certificates and profiles for one team or service.
type CertApplication struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	ProfileCount     int       `json:"profileCount"`
	MemberCount      int       `json:"memberCount"`
	CertificateCount int       `json:"certificateCount"`
	IsMember         bool      `json:"isMember"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// CertProfileCA is the issuing CA embedded in a profile.
type CertProfileCA struct {
	Name string `json:"name"`
}

// CertProfileMetrics counts a profile's certificates by state.
type CertProfileMetrics struct {
	Total    int `json:"totalCertificates"`
	Active   int `json:"activeCertificates"`
	Expired  int `json:"expiredCertificates"`
	Expiring int `json:"expiringCertificates"`
	Revoked  int `json:"revokedCertificates"`
}

// CertAlert is a certificate alert (expiration, renewal, ...).
type CertAlert struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	EventType   string             `json:"eventType"`
	AlertBefore string             `json:"alertBefore"`
	Enabled     bool               `json:"enabled"`
	Channels    []CertAlertChannel `json:"channels"`
	LastRun     *CertAlertRun      `json:"lastRun"`
	CreatedAt   time.Time          `json:"createdAt"`
}

// CertAlertChannel is where an alert is delivered.
type CertAlertChannel struct {
	ChannelType string `json:"channelType"`
	Enabled     bool   `json:"enabled"`
}

// CertAlertRun is an alert's most recent evaluation.
type CertAlertRun struct {
	Timestamp time.Time `json:"timestamp"`
	Status    string    `json:"status"`
	Error     string    `json:"error"`
}

// maxCertificates bounds how many certificates one listing fetches.
const maxCertificates = 10000

// post performs an authenticated POST whose purpose is reading (search
// endpoints). It retries once when the token is rejected, like get.
func (c *Client) post(ctx context.Context, path string, body any, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.auth.Token(ctx, c)
		if err != nil {
			return err
		}
		err = c.do(ctx, http.MethodPost, path, nil, bytes.NewReader(buf), tok, out)
		if attempt == 0 && tokenRejected(err) {
			c.auth.Invalidate()
			continue
		}
		return err
	}
}

// ListCertificates implements API. Results are sorted by expiry, soonest
// first. This uses Infisical's search endpoint (a POST that only reads).
func (c *Client) ListCertificates(ctx context.Context, projectID string) ([]Certificate, error) {
	path := "/api/v1/projects/" + url.PathEscape(projectID) + "/certificates/search"
	var all []Certificate
	for len(all) < maxCertificates {
		var r struct {
			Certificates []Certificate `json:"certificates"`
			TotalCount   int           `json:"totalCount"`
		}
		body := map[string]any{"offset": len(all), "limit": 100, "sortBy": "notAfter", "sortOrder": "asc"}
		err := c.post(ctx, path, body, &r)
		if routeMissing(err) {
			return c.listCertificatesLegacy(ctx, projectID)
		}
		if err != nil {
			return nil, err
		}
		all = append(all, r.Certificates...)
		if len(r.Certificates) == 0 || len(all) >= r.TotalCount {
			break
		}
	}
	return all, nil
}

// listCertificatesLegacy is for self-hosted releases without the search route.
func (c *Client) listCertificatesLegacy(ctx context.Context, projectID string) ([]Certificate, error) {
	var all []Certificate
	for len(all) < maxCertificates {
		var r struct {
			Certificates []Certificate `json:"certificates"`
			TotalCount   int           `json:"totalCount"`
		}
		q := url.Values{"offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(projectID)+"/certificates", q, &r)
		if routeMissing(err) {
			err = c.get(ctx, "/api/v1/workspace/"+url.PathEscape(projectID)+"/certificates", q, &r)
		}
		if err != nil {
			return nil, err
		}
		all = append(all, r.Certificates...)
		if len(r.Certificates) == 0 || len(all) >= r.TotalCount {
			break
		}
	}
	return all, nil
}

// GetCertificate implements API.
func (c *Client) GetCertificate(ctx context.Context, projectID, id string) (Certificate, error) {
	var r struct {
		Certificate Certificate `json:"certificate"`
	}
	q := url.Values{"projectId": {projectID}}
	err := c.get(ctx, "/api/v1/cert-manager/certificates/"+url.PathEscape(id), q, &r)
	return r.Certificate, err
}

// GetCertificatePEM implements API: the public certificate and chain only.
func (c *Client) GetCertificatePEM(ctx context.Context, projectID, id string) (CertificatePEM, error) {
	var r CertificatePEM
	q := url.Values{"projectId": {projectID}}
	err := c.get(ctx, "/api/v1/cert-manager/certificates/"+url.PathEscape(id)+"/certificate", q, &r)
	return r, err
}

// ListCAs implements API.
func (c *Client) ListCAs(ctx context.Context, projectID string) ([]CA, error) {
	var r struct {
		CAs []CA `json:"cas"`
	}
	err := c.get(ctx, "/api/v1/projects/"+url.PathEscape(projectID)+"/cas", nil, &r)
	if routeMissing(err) {
		err = c.get(ctx, "/api/v1/workspace/"+url.PathEscape(projectID)+"/cas", nil, &r)
	}
	return r.CAs, err
}

// ListCertProfiles implements API. applicationID may be empty for all.
func (c *Client) ListCertProfiles(ctx context.Context, projectID, applicationID string) ([]CertProfile, error) {
	var all []CertProfile
	for len(all) < maxCertificates {
		var r struct {
			Profiles []CertProfile `json:"certificateProfiles"`
		}
		q := url.Values{"projectId": {projectID}, "offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		if applicationID != "" {
			q.Set("applicationId", applicationID)
		}
		if err := c.get(ctx, "/api/v1/cert-manager/certificate-profiles", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Profiles...)
		if len(r.Profiles) < 100 {
			break
		}
	}
	return all, nil
}

// ListCertAlerts implements API.
func (c *Client) ListCertAlerts(ctx context.Context, projectID string) ([]CertAlert, error) {
	var all []CertAlert
	for len(all) < maxCertificates {
		var r struct {
			Alerts []CertAlert `json:"alerts"`
			Total  int         `json:"total"`
		}
		q := url.Values{"projectId": {projectID}, "offset": {strconv.Itoa(len(all))}, "limit": {"100"}}
		if err := c.get(ctx, "/api/v1/cert-manager/alerts", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Alerts...)
		if len(r.Alerts) == 0 || len(all) >= r.Total {
			break
		}
	}
	return all, nil
}

// ListCertApplications implements API. isMember is not sent, so every
// application the caller can see is returned, not just its own.
func (c *Client) ListCertApplications(ctx context.Context, projectID string) ([]CertApplication, error) {
	var all []CertApplication
	for len(all) < maxCertificates {
		var r struct {
			Applications []CertApplication `json:"applications"`
			Total        int               `json:"total"`
		}
		q := url.Values{"projectId": {projectID}, "offset": {strconv.Itoa(len(all))}, "limit": {"100"}, "orderBy": {"name"}, "orderDirection": {"asc"}}
		if err := c.get(ctx, "/api/v1/cert-manager/applications", q, &r); err != nil {
			return nil, err
		}
		all = append(all, r.Applications...)
		if len(r.Applications) == 0 || len(all) >= r.Total {
			break
		}
	}
	return all, nil
}
