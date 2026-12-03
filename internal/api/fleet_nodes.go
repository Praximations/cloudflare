package api

import (
	"context"
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// Node endpoints. Single nodes are returned as control.NodeView: the node
// without its token digest, plus what the Hub observes about its edge and
// whether the current health feed lists it as down. Every endpoint names
// one node by ID; there are no bulk or "all nodes" operations.

func (s *server) listNodes(w http.ResponseWriter, r *http.Request) {
	views, err := s.svc.Nodes(r.Context())
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeList(w, views)
}

func (s *server) getNode(w http.ResponseWriter, r *http.Request) {
	v, err := s.svc.GetNodeView(r.Context(), r.PathValue("node_id"))
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, v.Version, v)
}

// patchNode applies a partial update ({state?, cohort?, labels?, addrs?,
// weight?, region?, provider?, cell?}); omitted fields keep their values.
// If-Match applies. Setting state "disabled" revokes the node's token.
func (s *server) patchNode(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var p control.NodePatch
	if err := decodeJSON(w, r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	n, rev, err := s.svc.UpdateNode(r.Context(), r.PathValue("node_id"), p, want)
	s.writeNode(w, r, n, rev, err)
}

func (s *server) deleteNode(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteNode(r.Context(), r.PathValue("node_id"), want)
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	deleted(w, rev)
}

// drainNode sets the node to draining: its addresses leave steering
// answers with the next config while it keeps serving.
func (s *server) drainNode(w http.ResponseWriter, r *http.Request) {
	s.transition(w, r, s.svc.DrainNode)
}

// undrainNode sets a draining node back to active.
func (s *server) undrainNode(w http.ResponseWriter, r *http.Request) {
	s.transition(w, r, s.svc.UndrainNode)
}

func (s *server) transition(w http.ResponseWriter, r *http.Request, op func(context.Context, string, uint64) (*model.Node, model.Rev, error)) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	n, rev, err := op(r.Context(), r.PathValue("node_id"), want)
	s.writeNode(w, r, n, rev, err)
}

// writeNode answers a node write with the node's view.
func (s *server) writeNode(w http.ResponseWriter, r *http.Request, n *model.Node, rev model.Rev, err error) {
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, n.Version, s.svc.NodeViewOf(n))
}

// rotateNodeToken issues a fresh token for the node (re-provisioning, e.g.
// after it lost its identity file or was re-enabled). The old token stops
// working at once. The answer is the edge's complete identity
// (configsync.Identity), ready to be written to its identity file; the
// token is shown only here.
func (s *server) rotateNodeToken(w http.ResponseWriter, r *http.Request) {
	id, rev, err := s.svc.RotateNodeTokenAdmin(r.Context(), r.PathValue("node_id"))
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeJSON(w, http.StatusOK, id)
}
