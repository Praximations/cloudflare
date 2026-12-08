// Package assemble is the composition root shared by cmd/platform and
// internal/testenv. It wires the platform's packages together once, so the
// subtle parts of that wiring live in one place:
//
//   - the control stack (NewControl): the store, the config Hub with its
//     Authorize, Cohort and Target hooks closing over the Service (the
//     construction order documented in internal/control/fleet.go and
//     rollout.go: Hub first, then `svc, err = control.New(...)`, before
//     anything serves), the dev CA and ACME issuers, and the REST API
//     handler with the Hub's edge endpoints;
//   - the rollout seed hold: Control.Run logs how to release it and
//     Control.ApproveSeedHold releases it;
//   - the edge stack (NewEdge): edge.Options from a plain EdgeConfig, the
//     config source (in-process Hub.SourceFor wrapped in
//     configsync.RoundTrip, HTTP long-poll with node enrollment and token
//     rotation, or a file), the origin dial policy and the listeners
//     (Listen).
//
// It parses no flags, imports no testing package, keeps no globals and
// never panics or exits: every failure is an error.
//
// # Usage
//
// An all-in-one platform (what `platform dev` and testenv build):
//
//	ctl, err := assemble.NewControl(ctx, assemble.ControlConfig{
//		AdminTokens: []string{adminToken},
//		DevCA:       true,
//		Options: control.Options{
//			DevMode:  true, // immediate rollout lane, ForceActivate
//			Platform: compile.Platform{EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "127.0.0.1"}}},
//		},
//	})
//	if err != nil { ... }
//	defer ctl.Close() // closes the store; after Run returned
//
//	lns, err := assemble.Listen(assemble.ListenAddrs{
//		HTTP: "127.0.0.1:0", HTTPS: "127.0.0.1:0", DNS: "127.0.0.1:0", Admin: "127.0.0.1:0",
//	})
//	if err != nil { ... }
//	addrs := assemble.Addrs(lns) // the bound addresses
//	e, err := assemble.NewEdge(ctx, assemble.EdgeConfig{
//		EdgeID:    "dev-1",
//		Hub:       ctl.Hub, // in-process source: RoundTrip(Hub.SourceFor("dev-1"))
//		Listeners: lns,     // owned by e from here on, also on error
//		Origins:   egress.Policy{AllowLoopback: true, AllowPrivate: true},
//	})
//	if err != nil { ... }
//
//	apiLn, _ := net.Listen("tcp", "127.0.0.1:0")
//	go ctl.Run(ctx, apiLn, nil) // API + /edge/v1 on apiLn, background loops
//	go e.Run(ctx)               // listeners, sync, reports; bounded shutdown when ctx ends
//
// A remote edge enrolls over HTTP instead (`platform edge`, testenv with
// HTTPSync):
//
//	e, err := assemble.NewEdge(ctx, assemble.EdgeConfig{
//		EdgeID:     "edge-a",                 // the node name at enrollment
//		ControlURL: "https://cp.example.net",  // or http:// on loopback
//		JoinToken:  joinToken,                // used only when no identity is saved
//		StateDir:   dir,                      // lkg.json and identity.json
//		Listeners:  lns,
//	})
//	// e.ID is the node ID the control plane assigned; Run rotates the node
//	// token at half-life and saves the new identity.
//
// Writes return X-Config-Revision; wait for an edge to apply revision N with
// Control.Service.WaitApplied(ctx, N) (or GET /api/v1/config/status?wait_rev=N).
// With a staged lane (control.Options.RolloutLane normal or emergency) and
// fresh edges, the first revision is held as a seed hold until approved:
// call Control.ApproveSeedHold once the rollout state reports it.
package assemble
