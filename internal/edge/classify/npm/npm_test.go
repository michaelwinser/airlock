package npm_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/classifytest"
	"github.com/michaelwinser/airlock/internal/edge/classify/npm"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	meta := func(pkg, v string) classify.Result {
		return classify.Result{Kind: classify.KindMetadata, Package: pkg, Version: v}
	}
	art := func(pkg, v, f string) classify.Result {
		return classify.Result{Kind: classify.KindArtifact, Package: pkg, Version: v, Filename: f}
	}
	classifytest.Run(t, npm.Classifier{}, npm.Type, map[string]classify.Result{
		"lodash":                        meta("pkg:npm/lodash", ""),
		"lodash/-/lodash-4.17.21.tgz":   art("pkg:npm/lodash", "4.17.21", "lodash-4.17.21.tgz"),
		"lodash/4.17.21":                meta("pkg:npm/lodash", "4.17.21"),
		"lodash/latest":                 meta("pkg:npm/lodash", ""),
		"JSONStream":                    meta("pkg:npm/JSONStream", ""),
		"@types/node":                   meta("pkg:npm/%40types/node", ""),
		"@types/node/-/node-20.1.0.tgz": art("pkg:npm/%40types/node", "20.1.0", "node-20.1.0.tgz"),
		"@babel/core/7.24.0":            meta("pkg:npm/%40babel/core", "7.24.0"),
		"is-number/-/is-number-7.0.0-beta.1+build.5.tgz":          art("pkg:npm/is-number", "7.0.0-beta.1+build.5", "is-number-7.0.0-beta.1+build.5.tgz"),
		"airlock-fixture-hello/-/airlock-fixture-hello-1.1.0.tgz": art("pkg:npm/airlock-fixture-hello", "1.1.0", "airlock-fixture-hello-1.1.0.tgz"),
		// Not a package request.
		"":                                  classify.Other,
		"-/v1/search":                       classify.Other,
		"-/npm/v1/security/advisories/bulk": classify.Other,
		"@types":                            classify.Other,
		"@/x":                               classify.Other,
		"lodash/":                           classify.Other,
		"lodash/-/other-1.0.0.tgz":          classify.Other,
		"lodash/-/lodash-latest.tgz":        classify.Other,
		"lodash/-/lodash-1.0.0.zip":         classify.Other,
		"lodash/a/b":                        classify.Other,
		"../etc/passwd":                     classify.Other,
		"lo dash":                           classify.Other,
		"foo@1.0.0":                         classify.Other,
	})
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"lodash", "@types/node/-/node-20.1.0.tgz", "lodash/4.17.21", "-/v1/search", "@x/y/z"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		classifytest.Invariants(t, npm.Type, npm.Classifier{}.Classify(path))
	})
}
