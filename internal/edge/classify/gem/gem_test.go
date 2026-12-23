package gem_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/classifytest"
	"github.com/michaelwinser/airlock/internal/edge/classify/gem"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	meta := func(pkg, v string) classify.Result {
		return classify.Result{Kind: classify.KindMetadata, Package: pkg, Version: v}
	}
	art := func(pkg, v, f string) classify.Result {
		return classify.Result{Kind: classify.KindArtifact, Package: pkg, Version: v, Filename: f}
	}
	classifytest.Run(t, gem.Classifier{}, gem.Type, map[string]classify.Result{
		"info/rainbow":                             meta("pkg:gem/rainbow", ""),
		"gems/rainbow-3.1.1.gem":                   art("pkg:gem/rainbow", "3.1.1", "rainbow-3.1.1.gem"),
		"gems/aws-sdk-s3-1.143.0.gem":              art("pkg:gem/aws-sdk-s3", "1.143.0", "aws-sdk-s3-1.143.0.gem"),
		"gems/nokogiri-1.16.0-x86_64-linux.gem":    art("pkg:gem/nokogiri", "1.16.0", "nokogiri-1.16.0-x86_64-linux.gem"),
		"gems/ffi-1.15.5-x86_64-darwin-19.gem":     art("pkg:gem/ffi", "1.15.5", "ffi-1.15.5-x86_64-darwin-19.gem"),
		"gems/rails-7.1.0.rc1.gem":                 art("pkg:gem/rails", "7.1.0.rc1", "rails-7.1.0.rc1.gem"),
		"gems/airlock-fixture-hello-1.1.0.gem":     art("pkg:gem/airlock-fixture-hello", "1.1.0", "airlock-fixture-hello-1.1.0.gem"),
		"quick/Marshal.4.8/rake-13.2.1.gemspec.rz": meta("pkg:gem/rake", "13.2.1"),
		// Not a gem request.
		"versions":                              classify.Other,
		"names":                                 classify.Other,
		"specs.4.8.gz":                          classify.Other,
		"info/":                                 classify.Other,
		"info/-x":                               classify.Other,
		"gems/rainbow.gem":                      classify.Other,
		"gems/rainbow-3.1.1.tar":                classify.Other,
		"gems/rainbow-3..1.gem":                 classify.Other,
		"gems/-1.0.gem":                         classify.Other,
		"gems/rainbow-1.0-.gem":                 classify.Other,
		"quick/Marshal.4.8/rake-13.2.1.gemspec": classify.Other,
		"quick/Marshal.4.8/rake.gemspec.rz":     classify.Other,
		"gems/a/b-1.0.gem":                      classify.Other,
	})
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"info/rainbow", "gems/nokogiri-1.16.0-x86_64-linux.gem", "quick/Marshal.4.8/a-1.gemspec.rz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		classifytest.Invariants(t, gem.Type, gem.Classifier{}.Classify(path))
	})
}
