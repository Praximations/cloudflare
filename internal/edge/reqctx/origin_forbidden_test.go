package reqctx_test

import (
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// The proxy, which produces the forbidden-origin error, declares its own
// constant; it must stay the shared one's value.
func TestErrOriginForbiddenMatchesProxy(t *testing.T) {
	if reqctx.ErrOriginForbidden != proxy.ErrOriginForbidden {
		t.Fatalf("reqctx.ErrOriginForbidden = %q, proxy.ErrOriginForbidden = %q", reqctx.ErrOriginForbidden, proxy.ErrOriginForbidden)
	}
	if reqctx.ErrOriginForbidden == reqctx.ErrOriginUnreachable {
		t.Fatal("the forbidden-origin code must differ from origin_unreachable")
	}
}
