package policy

import "net/netip"

// Value is a field value supplied by an Env. Known=false means the value is
// unknown (a signal the module could not determine); it then takes part in
// three-valued logic. Only the member matching Type is meaningful.
type Value struct {
	Type  Type
	Str   string
	Int   int64
	Bool  bool
	IP    netip.Addr
	Known bool
}

// StringValue returns a known String value.
func StringValue(s string) Value { return Value{Type: TString, Str: s, Known: true} }

// IntValue returns a known Int value.
func IntValue(n int64) Value { return Value{Type: TInt, Int: n, Known: true} }

// BoolValue returns a known Bool value.
func BoolValue(b bool) Value { return Value{Type: TBool, Bool: b, Known: true} }

// IPValue returns a known IP value; an invalid address is unknown.
func IPValue(a netip.Addr) Value {
	if !a.IsValid() {
		return Value{Type: TIP}
	}
	return Value{Type: TIP, IP: a, Known: true}
}

// UnknownValue returns the unknown value of type t.
func UnknownValue(t Type) Value { return Value{Type: t} }

// Env supplies field values to Eval. Eval calls Get lazily, only for fields
// the evaluation actually reaches, once per reference (an Env shared by
// several rules should memoise expensive signals; see reqctx.Info.Signal).
//
// Get must return a value of ref.Field.Type. A value whose Type is set to a
// different type, or an invalid IP, is treated as unknown. A value whose Type
// is left as TInvalid is read as the field's type. Strings longer than
// ref.Field.MaxLen are truncated to MaxLen. Non-signal fields should always
// be known (an absent header is "", not unknown).
type Env interface {
	Get(ref FieldRef) Value
}

// StaticEnv is an Env backed by a map from field references in expression
// syntax (FieldRef.String(): `http.host`, `http.request.headers["x-id"]`) to
// values. Missing entries are unknown. Intended for tests and dry runs.
type StaticEnv map[string]Value

// Get implements Env.
func (e StaticEnv) Get(ref FieldRef) Value { return e[ref.String()] }

// unknownEnv answers every field as unknown (used for a nil Env).
type unknownEnv struct{}

func (unknownEnv) Get(ref FieldRef) Value { return Value{Type: ref.Field.Type} }

// Tri is a three-valued (Kleene) truth value.
type Tri uint8

// Truth values.
const (
	False Tri = iota
	True
	Unknown
)

func (t Tri) String() string {
	switch t {
	case False:
		return "false"
	case True:
		return "true"
	}
	return "unknown"
}

func triOf(b bool) Tri {
	if b {
		return True
	}
	return False
}

func (t Tri) not() Tri {
	switch t {
	case False:
		return True
	case True:
		return False
	}
	return Unknown
}

// Budget is a runtime budget in cost units, shared by every rule a phase
// evaluates (at the edge, the smaller of the phase's PhaseCost and the
// per-request evaluation budget). Eval decrements Steps by the same unit
// costs the static cost model uses, with actual lengths, and fails with
// ErrBudget when a charge would take it below zero; that charge is not
// taken, so Steps keeps what was left for the rules after it.
type Budget struct {
	Steps int
}

// Set is a named list (or a set literal) of IPs/prefixes or strings.
type Set interface {
	ContainsString(string) bool
	ContainsIP(netip.Addr) bool
}

// Sets maps list names (without '$') to their contents.
type Sets map[string]Set
