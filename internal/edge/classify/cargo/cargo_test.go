package cargo_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/cargo"
	"github.com/michaelwinser/airlock/internal/edge/classify/classifytest"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	meta := func(pkg string) classify.Result {
		return classify.Result{Kind: classify.KindMetadata, Package: pkg}
	}
	art := func(pkg, v, f string) classify.Result {
		return classify.Result{Kind: classify.KindArtifact, Package: pkg, Version: v, Filename: f}
	}
	classifytest.Run(t, cargo.Classifier{}, cargo.Type, map[string]classify.Result{
		"1/a":                              meta("pkg:cargo/a"),
		"2/cc":                             meta("pkg:cargo/cc"),
		"3/s/syn":                          meta("pkg:cargo/syn"),
		"it/oa/itoa":                       meta("pkg:cargo/itoa"),
		"se/rd/serde_json":                 meta("pkg:cargo/serde_json"),
		"ai/rl/airlock-fixture-hello":      meta("pkg:cargo/airlock-fixture-hello"),
		"crates/itoa/1.0.11/download":      art("pkg:cargo/itoa", "1.0.11", "itoa-1.0.11.crate"),
		"crates/Inflector/0.11.4/download": art("pkg:cargo/Inflector", "0.11.4", "Inflector-0.11.4.crate"),
		"crates/windows-sys/0.52.0-rc.1+meta/download": art("pkg:cargo/windows-sys", "0.52.0-rc.1+meta", "windows-sys-0.52.0-rc.1+meta.crate"),
		// Not a crate request.
		"config.json":                 classify.Other,
		"":                            classify.Other,
		"3/x/syn":                     classify.Other,
		"2/abc":                       classify.Other,
		"1/ab":                        classify.Other,
		"it/ob/itoa":                  classify.Other,
		"It/Oa/Itoa":                  classify.Other,
		"itoa":                        classify.Other,
		"crates/itoa/1.0.11":          classify.Other,
		"crates/itoa/latest/download": classify.Other,
		"crates/1toa/1.0.0/download":  classify.Other,
		"crates/../1.0.0/download":    classify.Other,
	})
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"it/oa/itoa", "crates/itoa/1.0.11/download", "3/s/syn", "config.json"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		classifytest.Invariants(t, cargo.Type, cargo.Classifier{}.Classify(path))
	})
}
