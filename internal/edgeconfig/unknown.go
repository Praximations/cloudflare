package edgeconfig

import (
	"bytes"
	"encoding"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
)

// MaxIgnoredSettings bounds the paths of settings a build does not know.
const MaxIgnoredSettings = 32

// maxSettingName bounds one member name in such a path, in bytes.
const maxSettingName = 64

// UnknownSettings returns the settings in raw, an encoded config, that this
// build has no field for, whether raw's digest covers them or not: paths
// such as "zones[].settings.early_hints", sorted, each once, at most
// MaxIgnoredSettings. Only names are reported, never values, and nothing
// below an unknown name. raw must be a config that Decode accepts; members
// inside signatures are not looked at.
func UnknownSettings(raw []byte) []string {
	w := &settingsWalker{dec: json.NewDecoder(bytes.NewBuffer(raw)), seen: make(map[string]bool), fields: make(map[reflect.Type][]jsonField)}
	_ = w.value(reflect.TypeFor[Config](), "") // raw was decoded before: what cannot be walked is not reported
	out := make([]string, 0, len(w.seen))
	for p := range w.seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

type settingsWalker struct {
	dec    *json.Decoder
	seen   map[string]bool
	fields map[reflect.Type][]jsonField
	raw    json.RawMessage // skip's buffer
}

// value reads one JSON value that was decoded into a t, for which
// holdsFields is true, at path.
func (w *settingsWalker) value(t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	tok, err := w.dec.Token()
	if err != nil {
		return err
	}
	if _, ok := tok.(json.Delim); !ok {
		return nil // null
	}
	if t.Kind() == reflect.Struct {
		err = w.object(t, path)
	} else {
		for err == nil && w.dec.More() {
			err = w.value(t.Elem(), path+"[]")
		}
	}
	if err != nil {
		return err
	}
	_, err = w.dec.Token() // the closing delimiter
	return err
}

// object reads the members of a JSON object that was decoded into struct t.
func (w *settingsWalker) object(t reflect.Type, path string) error {
	fields, ok := w.fields[t]
	if !ok {
		fields = jsonFields(t)
		w.fields[t] = fields
	}
	for w.dec.More() {
		tok, err := w.dec.Token()
		if err != nil {
			return err
		}
		name, _ := tok.(string)
		// encoding/json takes the exact name, else one that differs only in case.
		i := slices.IndexFunc(fields, func(f jsonField) bool { return f.name == name })
		if i < 0 {
			i = slices.IndexFunc(fields, func(f jsonField) bool { return strings.EqualFold(f.name, name) })
		}
		switch {
		case i < 0:
			w.report(path, name)
			err = w.skip()
		case !fields[i].holds, path == "" && fields[i].name == "signatures":
			err = w.skip()
		case path == "":
			err = w.value(fields[i].typ, fields[i].name)
		default:
			err = w.value(fields[i].typ, path+"."+fields[i].name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *settingsWalker) report(path, name string) {
	if len(w.seen) >= MaxIgnoredSettings {
		return
	}
	if len(name) > maxSettingName {
		name = strings.ToValidUTF8(name[:maxSettingName], "") + "..."
	}
	if path != "" {
		name = path + "." + name
	}
	w.seen[name] = true
}

// skip reads one JSON value.
func (w *settingsWalker) skip() error { return w.dec.Decode(&w.raw) }

// jsonField is a struct field as encoding/json sees it.
type jsonField struct {
	name  string
	typ   reflect.Type
	holds bool // holdsFields(typ)
}

// jsonFields returns the members a struct t encodes to, in order. The
// contract's types embed nothing (TestContract).
func jsonFields(t reflect.Type) []jsonField {
	var out []jsonField
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if !f.IsExported() || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		out = append(out, jsonField{name, f.Type, holdsFields(f.Type)})
	}
	return out
}

// holdsFields reports whether a value of type t can hold a struct whose
// members have names in the contract. Types with their own JSON form
// (times, durations, raw messages) do not, nor do maps: the contract has
// none (TestContract).
func holdsFields(t reflect.Type) bool {
	for {
		p := reflect.PointerTo(t)
		if p.Implements(reflect.TypeFor[json.Unmarshaler]()) || p.Implements(reflect.TypeFor[encoding.TextUnmarshaler]()) {
			return false
		}
		switch t.Kind() {
		case reflect.Struct:
			return true
		case reflect.Pointer, reflect.Slice, reflect.Array:
			t = t.Elem()
		default:
			return false
		}
	}
}
