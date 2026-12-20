package model

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Sharing of global lists and pools with zones (List.Zones, Pool.Zones).
//
// Lists and pools are global objects. A token limited to zones (a viewer
// with zones, every editor) may reference one from its zones' rules,
// routes and rule tests only if the object is shared with the zone; tokens
// not limited to zones are not affected. Zones holds the zone IDs it is
// shared with, or ShareAllZones alone for every zone (zones created later
// included). Empty: no zone, the default of a new list or pool. nil only
// in an object stored by an earlier version: the control plane shares it
// at start with the zones whose stored rules or routes reference it.
const (
	// ShareAllZones, as the only entry of Zones, shares a list or pool
	// with every zone.
	ShareAllZones = "*"
	// MaxShareZones bounds the zone IDs of one list's or pool's Zones
	// (share with ShareAllZones beyond that), like a token's zones
	// (api.MaxTokenZones): a zone-scoped rule write reads the sharing of
	// every list.
	MaxShareZones = 100
	// maxShareZoneIDLen bounds one entry.
	maxShareZoneIDLen = 64
)

// NormalizeShareZones trims, sorts and de-duplicates zone IDs. nil stays
// nil (not given; or stored by an earlier version), so that an update can
// tell "keep the sharing" from "share with no zone" (empty).
func NormalizeShareZones(zones []string) []string {
	if zones == nil {
		return nil
	}
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		out = append(out, strings.TrimSpace(z))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ShareZoneErrorsAt returns err with the fields "zones[i]" of a
// *ValidationError found on NormalizeShareZones(sent) (sorted and
// de-duplicated) renamed to the index in sent, the zones as the request
// sent them, of the same zone (its first occurrence), so that an error
// names the element the client sent. Other errors and fields are
// returned as they are.
func ShareZoneErrorsAt(err error, sent []string) error {
	var ve *ValidationError
	if len(sent) == 0 || !errors.As(err, &ve) || ve == nil {
		return err
	}
	norm := NormalizeShareZones(sent)
	for i, fe := range ve.Errors {
		n, ok := shareZoneIndex(fe.Field)
		if !ok || n >= len(norm) {
			continue
		}
		for j, z := range sent {
			if strings.TrimSpace(z) == norm[n] {
				ve.Errors[i].Field = fmt.Sprintf("zones[%d]", j)
				break
			}
		}
	}
	return err
}

// shareZoneIndex returns i of a field "zones[i]".
func shareZoneIndex(field string) (int, bool) {
	rest, ok := strings.CutPrefix(field, "zones[")
	digits, closed := strings.CutSuffix(rest, "]")
	n, err := strconv.Atoi(digits)
	return n, ok && closed && err == nil && strconv.Itoa(n) == digits
}

// ValidateShareZones checks a sharing value (field "zones"): either
// ShareAllZones alone or at most MaxShareZones zone IDs.
func ValidateShareZones(zones []string) error {
	ve := &ValidationError{}
	validateShareZones(ve, "zones", zones)
	return ve.Err()
}

// validateShareZones adds the errors of zones to ve under field: either
// ShareAllZones alone or at most MaxShareZones zone IDs.
func validateShareZones(ve *ValidationError, field string, zones []string) {
	if len(zones) > MaxShareZones {
		ve.Add(field, "lists %d zones; the limit is %d (share with every zone with [%q])", len(zones), MaxShareZones, ShareAllZones)
		return
	}
	for i, z := range zones {
		f := fmt.Sprintf("%s[%d]", field, i)
		switch {
		case z == ShareAllZones && len(zones) > 1:
			ve.Add(f, "%q shares with every zone: list no zone ID with it", ShareAllZones)
		case z == ShareAllZones:
		case !validShareZoneID(z):
			ve.Add(f, "%q is not a zone ID (want %s_..., or [%q] for every zone)", clip(z, 80), PrefixZone, ShareAllZones)
		}
	}
}

// validShareZoneID reports whether z looks like a zone ID: the zone
// prefix and '_', then lowercase letters, digits and '_'.
func validShareZoneID(z string) bool {
	rest, ok := strings.CutPrefix(z, PrefixZone+"_")
	if !ok || rest == "" || len(z) > maxShareZoneIDLen {
		return false
	}
	for _, c := range rest {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// SharedWith reports whether zones (a List.Zones or Pool.Zones) shares
// the object with zone zoneID. nil (an object stored by an earlier version
// and not yet shared) shares with no zone.
func SharedWith(zones []string, zoneID string) bool {
	for _, z := range zones {
		if z == ShareAllZones || z == zoneID {
			return true
		}
	}
	return false
}
