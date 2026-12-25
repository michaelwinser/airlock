// Package config loads a binary's configuration (ARCH-CFG-1, CODE-CFG-1):
// one YAML file, then AIRLOCK_* environment overrides, into a typed struct
// whose defaults the caller has already set.
//
// The environment key for a field is AIRLOCK_ plus its YAML key path in
// upper snake case: `identity.allow_anonymous` is
// AIRLOCK_IDENTITY_ALLOW_ANONYMOUS. Unknown YAML keys are errors, so a typo
// cannot silently leave a default in place.
package config

import (
	"bytes"
	"encoding"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EnvPrefix starts every environment override.
const EnvPrefix = "AIRLOCK_"

// Load decodes the YAML file at path (skipped if path is empty) into dst, a
// pointer to a struct, then applies overrides from lookup (os.LookupEnv in
// production).
func Load(path string, dst any, lookup func(string) (string, bool)) error {
	if path != "" {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the config file.
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) { // io.EOF: an empty file.
			return fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return errors.New("config: dst must be a pointer to a struct")
	}
	return applyEnv(v.Elem(), EnvPrefix, lookup)
}

func applyEnv(v reflect.Value, prefix string, lookup func(string) (string, bool)) error {
	var errs []error
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if key == "" || key == "-" || !f.IsExported() {
			continue
		}
		name := prefix + strings.ToUpper(key)
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct && !isScalar(fv) {
			errs = append(errs, applyEnv(fv, name+"_", lookup))
			continue
		}
		s, ok := lookup(name)
		if !ok {
			continue
		}
		if err := set(fv, s); err != nil {
			errs = append(errs, fmt.Errorf("%s=%q: %w", name, s, err))
		}
	}
	return errors.Join(errs...)
}

// isScalar reports whether a struct-kinded field is set from one string
// (it implements encoding.TextUnmarshaler, like Duration).
func isScalar(v reflect.Value) bool {
	_, ok := v.Addr().Interface().(encoding.TextUnmarshaler)
	return ok
}

func set(v reflect.Value, s string) error {
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
		return u.UnmarshalText([]byte(s)) //nolint:wrapcheck // Wrapped with the variable name by the caller.
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		b, err := strconv.ParseBool(s)
		if err != nil {
			return errors.New("want true or false")
		}
		v.SetBool(b)
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return errors.New("want an integer")
		}
		v.SetInt(n)
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("type %s cannot be set from the environment", v.Type())
		}
		// A comma-separated list; empty means none.
		items := reflect.MakeSlice(v.Type(), 0, 0)
		for item := range strings.SplitSeq(s, ",") {
			if item = strings.TrimSpace(item); item != "" {
				items = reflect.Append(items, reflect.ValueOf(item).Convert(v.Type().Elem()))
			}
		}
		v.Set(items)
	default:
		return fmt.Errorf("type %s cannot be set from the environment", v.Type())
	}
	return nil
}

// Duration is a time.Duration that also accepts a whole number of days,
// such as "7d" (CODE-TIME-1).
type Duration time.Duration

// UnmarshalText parses Go durations ("90s", "1h30m") and days ("7d").
func (d *Duration) UnmarshalText(b []byte) error {
	s := string(b)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid duration %q", s)
		}
		*d = Duration(time.Duration(n) * 24 * time.Hour)
		return nil
	}
	p, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(p)
	return nil
}

// MarshalText formats the duration as Go does.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }
