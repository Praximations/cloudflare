package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// listSummary is a list without its items (GET /lists).
type listSummary struct {
	model.Meta
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description,omitempty"`
	ItemCount   int    `json:"item_count"`
}

// listResponse is a list with the outcome of its write.
type listResponse struct {
	*model.List
	// UsedBy are the rules referencing the list; their zones were dry-run
	// compiled.
	UsedBy []control.ListUse `json:"used_by"`
	DryRun bool              `json:"dry_run,omitempty"`
}

// listItemsRequest is the body of POST /lists/{list_id}/items.
type listItemsRequest struct {
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
}

func (s *server) listLists(w http.ResponseWriter, r *http.Request) {
	all, err := s.svc.ListLists(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]listSummary, len(all))
	for i, l := range all {
		out[i] = listSummary{Meta: l.Meta, Name: l.Name, Kind: l.Kind, Description: l.Description, ItemCount: len(l.Items)}
	}
	writeList(w, out)
}

// createList creates a list; ?dry_run=true only validates it.
func (s *server) createList(w http.ResponseWriter, r *http.Request) {
	dry, err := dryRun(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var l model.List
	if err := decodeJSONLimit(w, r, maxListBody, &l); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.svc.CreateList(r.Context(), &l, dry)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := listResponse{List: res.List, UsedBy: res.UsedBy, DryRun: res.DryRun}
	if res.DryRun {
		setRevision(w, res.Rev)
		writeObject(w, http.StatusOK, res.List.Version, body)
		return
	}
	created(w, r, res.List.ID, res.Rev, res.List.Version, body)
}

func (s *server) getList(w http.ResponseWriter, r *http.Request) {
	l, err := s.svc.GetList(r.Context(), r.PathValue("list_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, l.Version, l)
}

// putList replaces a list; ?dry_run=true validates it and dry-runs the
// zones whose rules reference it without committing.
func (s *server) putList(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	dry, err := dryRun(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var l model.List
	if err := decodeJSONLimit(w, r, maxListBody, &l); err != nil {
		s.fail(w, r, err)
		return
	}
	l.ID, l.Version = r.PathValue("list_id"), want
	res, err := s.svc.UpdateList(r.Context(), &l, dry)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, res.Rev)
	writeObject(w, http.StatusOK, res.List.Version, listResponse{List: res.List, UsedBy: res.UsedBy, DryRun: res.DryRun})
}

// changeListItems adds and removes explicit items; If-Match applies to the
// list.
func (s *server) changeListItems(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req listItemsRequest
	if err := decodeJSONLimit(w, r, maxListBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.svc.UpdateListItems(r.Context(), r.PathValue("list_id"), req.Add, req.Remove, want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, res.Rev)
	writeObject(w, http.StatusOK, res.List.Version, listResponse{List: res.List, UsedBy: res.UsedBy})
}

func (s *server) deleteList(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteList(r.Context(), r.PathValue("list_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}
