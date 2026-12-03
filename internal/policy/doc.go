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
// Compile computes a static upper bound on the steps an evaluation takes:
// every AST node costs 1; a field reference adds Field.Cost; a string
// operation adds ceil(len/64) over the maximum lengths of its operands; a
// regex adds (20 + size/4) * ceil(maxLen/256), where size is the larger of
// the pattern length and its compiled program size; a set lookup adds
// ceil(maxLen/64) (strings), 1 (integers) or log2(ranges)+1 (IPs), and an
// IP $list lookup adds 18 (log2 of MaxListItems, +1). Rules above
// MaxRuleCost are rejected; PhaseCost checks MaxPhaseCost. Eval charges the
// same unit costs against a Budget using actual lengths, so it never takes
// more steps than the static bound, and fails with ErrBudget when the
// (phase-shared) budget runs out.
//
// # Phases and actions
//
// Phases run in the order access, firewall, firewall_managed, ratelimit,
// cache; see the Action* constants for action semantics.
package policy
