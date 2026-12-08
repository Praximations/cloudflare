package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"

	"github.com/Praximations/cloudflare/internal/connector"
)

func setupConnector(fs *flag.FlagSet, e *env) func(context.Context) int {
	var edges stringList
	fs.Var(&edges, "edge", "edge tunnel endpoint `host:port` (repeatable; the connector attaches to every one, use at least two)")
	tunnelID := fs.String("tunnel-id", "", "tunnel `ID` (from POST /api/v1/tunnels)")
	secretFile := fs.String("secret-file", "", "`file` holding the tunnel secret")
	origin := fs.String("origin", "", "local service `URL` requests are forwarded to, e.g. http://127.0.0.1:3000")
	caFile := fs.String("ca-file", "", "PEM `file` of CAs that verify the edges' certificates (default: the system pool)")
	serverName := fs.String("server-name", "", "TLS server `name` to verify on the edges (default: the host of each -edge)")
	return func(ctx context.Context) int {
		switch {
		case len(edges) == 0:
			return e.usageErr("connector", "at least one -edge is required")
		case *tunnelID == "":
			return e.usageErr("connector", "-tunnel-id is required")
		case *secretFile == "":
			return e.usageErr("connector", "-secret-file is required")
		case *origin == "":
			return e.usageErr("connector", "-origin is required")
		}
		secret, err := readSecretFile(e.log, "secret-file", *secretFile)
		if err != nil {
			return e.fail(fmt.Errorf("connector: %w", err))
		}
		var roots *x509.CertPool
		if *caFile != "" {
			if roots, err = loadCertPool("ca-file", *caFile); err != nil {
				return e.fail(fmt.Errorf("connector: %w", err))
			}
		}
		if connector.Version == "dev" {
			connector.Version = version
		}
		e.log.Info("connector starting", "tunnel", *tunnelID, "edges", len(edges), "origin", *origin)
		err = connector.Run(ctx, connector.Options{
			Edges:      edges,
			ServerName: *serverName,
			RootCAs:    roots,
			TunnelID:   *tunnelID,
			Secret:     secret,
			Service:    *origin,
			Logger:     e.log,
		})
		if err != nil {
			return e.fail(fmt.Errorf("connector: %w", err))
		}
		return exitOK
	}
}
