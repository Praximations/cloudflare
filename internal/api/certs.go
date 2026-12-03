package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/model"
)

// Certificates are always returned through Redacted, so the private key
// never leaves the control plane through the API.

// certRequest is the body of POST /certificates: either
// {"type":"managed","hostnames":[...],"issuer":""} or
// {"type":"uploaded","chain_pem":"...","key_pem":"..."}.
type certRequest struct {
	Type      string   `json:"type"`
	Hostnames []string `json:"hostnames"`
	Issuer    string   `json:"issuer"`
	ChainPEM  string   `json:"chain_pem"`
	KeyPEM    string   `json:"key_pem"`
}

// check rejects fields that do not belong to the request's type.
func (req *certRequest) check() error {
	ve := &model.ValidationError{}
	switch model.CertSource(req.Type) {
	case model.CertManaged:
		if req.ChainPEM != "" || req.KeyPEM != "" {
			ve.Add("chain_pem", "managed certificates are issued by the platform; omit chain_pem and key_pem")
		}
	case model.CertUploaded:
		if len(req.Hostnames) > 0 || req.Issuer != "" {
			ve.Add("hostnames", "uploaded certificates take their hostnames from the certificate; omit hostnames and issuer")
		}
	default:
		ve.Add("type", "must be \"managed\" or \"uploaded\"")
	}
	return ve.Err()
}

func (s *server) createCert(w http.ResponseWriter, r *http.Request) {
	var req certRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := req.check(); err != nil {
		s.fail(w, r, err)
		return
	}
	var (
		c   *model.Certificate
		rev model.Rev
		err error
	)
	zoneID := r.PathValue("zone_id")
	if model.CertSource(req.Type) == model.CertManaged {
		c, rev, err = s.svc.CreateManagedCert(r.Context(), zoneID, req.Hostnames, req.Issuer)
	} else {
		c, rev, err = s.svc.UploadCert(r.Context(), zoneID, req.ChainPEM, req.KeyPEM)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, c.ID, rev, c.Version, c.Redacted())
}

func (s *server) listCerts(w http.ResponseWriter, r *http.Request) {
	list, err := s.svc.ListCerts(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]*model.Certificate, 0, len(list))
	for _, c := range list {
		out = append(out, c.Redacted())
	}
	writeList(w, out)
}

func (s *server) getCert(w http.ResponseWriter, r *http.Request) {
	c, err := s.svc.GetCert(r.Context(), r.PathValue("zone_id"), r.PathValue("cert_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, c.Version, c.Redacted())
}

func (s *server) deleteCert(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteCert(r.Context(), r.PathValue("zone_id"), r.PathValue("cert_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}

func (s *server) renewCert(w http.ResponseWriter, r *http.Request) {
	c, rev, err := s.svc.RenewCert(r.Context(), r.PathValue("zone_id"), r.PathValue("cert_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, c.Version, c.Redacted())
}
