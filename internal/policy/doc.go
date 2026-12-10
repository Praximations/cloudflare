// Package policy is the platform's rule language (contract C6, decision D5):
// a small, typed, side-effect-free expression language with a static cost
// bound. The control plane compiles every expression at write time to
// validate it; the edge compiles the same source again into closures and
// evaluates it per request. It imports nothing internal.
//
// # Syntax (wirefilter-like)
//
//	expr    := or
//	or      := and (("or" | "||") and)*
//	and     := not (("and" | "&&") not)*
//	not     := ("not" | "!") not | cmp
//	cmp     := operand [ op operand | "in" set | "in" "$"list ]
//	operand := field ["[" string "]"] | literal | func "(" args ")" | "(" expr ")"
//	op      := == != < <= > >= contains starts_with ends_with matches
//	set     := "{" literal ([","] literal)* "}"
//
// Literals: "strings" (escapes \" \\ \n \t \xHH), integers, true/false, and
// bare IP and CIDR literals (192.0.2.1, 10.0.0.0/8, 2001:db8::/32; CIDRs only
// inside sets). Functions: lower(s), upper(s) (ASCII only, byte-wise),
// len(s) -> Int, url_decode(s) (%HH and '+'), known(field) -> Bool.
// Keywords are lowercase and case-sensitive. A bare Bool operand (field,
// known(), parenthesised expression, true/false) is a condition.
//
// # Types
//
// == and != apply to two operands of the same scalar type; < <= > >= to Int;
// contains, starts_with, ends_with and matches to String (matches takes a
// string literal RE2 pattern, compiled once). "in {set}" applies to String,
// Int and IP (IP sets may hold CIDRs); "in $list" to IP or String according
// to the list's kind. Map fields must be indexed with a string literal
// (header names are lowercased). Violations are compile errors (*Error, with
// a byte offset; FormatError renders a caret).
//
// # Semantics
//
// Three-valued (Kleene) logic: a comparison involving an unknown value is
// unknown, not unknown is unknown, false and x is false, true or x is true.
// A rule matches only if its expression is true. known(field) is never
// unknown. Strings compare byte-wise and case-sensitively.
//
// # Cost
//
// Compile computes a static upper bound on the cost units an evaluation
// charges. One unit is about one step of Go's regex NFA (one program
// instruction against one input byte), a few nanoseconds of CPU; the other
// operators are priced to cost at most about as much CPU per unit
// (BenchmarkCostModel; the measurements are next to MaxRuleCost). Every AST
// node costs 1 (a matches or in node 2); a field reference adds
// Field.Cost; ==, !=, starts_with and ends_with add ceil(len/64) over the
// maximum lengths of both operands, contains adds ceil(len/2), and lower,
// upper and url_decode add ceil(len/2) of their argument; a regex adds
// insts * (maxLen + 1), where insts is the size of its compiled program
// (at most MaxRegexInsts, or MaxStoredRegexInsts for a rule compiled with
// Options.Stored: counted repetitions such as [a-z]{1000} are short to
// write but large to run), plus, for a regex with a prefilter (literals
// every match contains, found by a scan before the regex runs; see
// prefilter.go), passes * (floor(maxLen/6) + 1) for the scan, a pass being
// one strings.Index search or one 64-bit word of a Shift-And automaton; a
// set lookup adds ceil(maxLen/64) (strings),
// 1 (integers) or log2(ranges)+1 (IPs), and an IP $list lookup adds 18
// (log2 of MaxListItems, +1). Program.CostDriver names the costliest
// length-dependent operation (its field and length bound), so that a
// refusal can say what to change.
//
// The limits depend on the class of the rule, and Compile does not apply
// them: a zone's own rules are limited to MaxRuleCost each and
// MaxPhaseCost per phase (PhaseCost), which is the edge's default
// evaluation budget, so that whatever the API admits evaluates within it
// for any input; platform-managed rules have their own ceilings,
// MaxManagedRuleCost and MaxManagedPhaseCost, and their own budget at the
// edge (see the measurements next to MaxRuleCost).
//
// Eval charges the same unit costs against a Budget using actual lengths,
// so it never charges more than the static bound, and fails with
// ErrBudget when the (phase-shared) budget runs out. A regex match is
// charged before it runs: a budget that cannot pay for the match fails
// without spending its CPU, and without taking the units, which stay in
// the budget for the next rule. A regex with a prefilter is charged its
// scan, and the match only when the scan finds one of its literals (else
// the regex cannot match, and is not run); the scan, too, is charged
// before it runs. The edge's per-request budget is the CPU bound.
//
// # Phases and actions
//
// Phases run in the order access, firewall, firewall_managed, ratelimit,
// cache; see the Action* constants for action semantics.
package policy
