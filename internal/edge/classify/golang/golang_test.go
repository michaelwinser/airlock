package golang_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/classifytest"
	"github.com/michaelwinser/airlock/internal/edge/classify/golang"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	meta := func(pkg, v string) classify.Result {
		return classify.Result{Kind: classify.KindMetadata, Package: pkg, Version: v}
	}
	art := func(pkg, v, f string) classify.Result {
		return classify.Result{Kind: classify.KindArtifact, Package: pkg, Version: v, Filename: f}
	}
	const pseudo = "v0.0.0-20170915032832-14c0d48ead0c"
	classifytest.Run(t, golang.Classifier{}, golang.Type, map[string]classify.Result{
		"rsc.io/quote/@v/list":                          meta("pkg:golang/rsc.io/quote", ""),
		"rsc.io/quote/@latest":                          meta("pkg:golang/rsc.io/quote", ""),
		"rsc.io/quote/@v/v1.5.2.info":                   meta("pkg:golang/rsc.io/quote", "v1.5.2"),
		"rsc.io/quote/@v/v1.5.2.mod":                    meta("pkg:golang/rsc.io/quote", "v1.5.2"),
		"rsc.io/quote/@v/v1.5.2.zip":                    art("pkg:golang/rsc.io/quote", "v1.5.2", "v1.5.2.zip"),
		"rsc.io/quote/@v/master.info":                   meta("pkg:golang/rsc.io/quote", ""),
		"golang.org/x/text/@v/" + pseudo + ".zip":       art("pkg:golang/golang.org/x/text", pseudo, pseudo+".zip"),
		"github.com/!burnt!sushi/toml/@v/v1.3.2.zip":    art("pkg:golang/github.com/BurntSushi/toml", "v1.3.2", "v1.3.2.zip"),
		"github.com/foo/bar/v2/@v/v2.0.1.zip":           art("pkg:golang/github.com/foo/bar/v2", "v2.0.1", "v2.0.1.zip"),
		"github.com/foo/bar/@v/v2.0.0+incompatible.zip": art("pkg:golang/github.com/foo/bar", "v2.0.0+incompatible", "v2.0.0+incompatible.zip"),
		"fixtures.airlock.test/hello/@v/v1.1.0.zip":     art("pkg:golang/fixtures.airlock.test/hello", "v1.1.0", "v1.1.0.zip"),
		// Not a module version.
		"sumdb/sum.golang.org/lookup/rsc.io/quote@v1.5.2": classify.Other,
		"sumdb/sum.golang.org/supported":                  classify.Other,
		"rsc.io/quote":                                    classify.Other,
		"rsc.io/quote/@v/":                                classify.Other,
		"rsc.io/quote/@v/v1.5.2":                          classify.Other,
		"rsc.io/quote/@v/v1.5.2.tar":                      classify.Other,
		"rsc.io/quote/@v/master.zip":                      classify.Other,
		"rsc.io/quote/@v/x/v1.zip":                        classify.Other,
		"github.com/foo/bar/@v/v2.0.1.zip":                classify.Other,
		"github.com/BurntSushi/toml/@v/v1.3.2.zip":        classify.Other,
		"../x/@v/list":                                    classify.Other,
	})
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"rsc.io/quote/@v/v1.5.2.zip", "github.com/!a/b/@v/list", "x.y/z/@latest", "sumdb/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		classifytest.Invariants(t, golang.Type, golang.Classifier{}.Classify(path))
	})
}
