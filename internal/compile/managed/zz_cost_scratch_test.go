package managed

import (
	"fmt"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
	"encoding/json"
)

func TestScratchCosts(t *testing.T) {
	var rs edgeconfig.ManagedRuleset
	if err := json.Unmarshal(coreJSON, &rs); err != nil { t.Fatal(err) }
	total := 0
	for _, r := range rs.Rules {
		p, err := policy.Compile(r.Expression, policy.Options{})
		if err != nil { fmt.Printf("%-28s ERROR %s\n", r.ID, policy.FormatError(r.Expression, err)); continue }
		total += p.Cost()
		fmt.Printf("%-28s cost %5d\n", r.ID, p.Cost())
	}
	fmt.Println("total", total)
}
