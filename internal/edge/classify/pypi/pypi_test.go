package pypi_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/classifytest"
	"github.com/michaelwinser/airlock/internal/edge/classify/pypi"
)

const hashDir = "packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/"

func TestClassify(t *testing.T) {
	t.Parallel()
	meta := func(pkg, v string) classify.Result {
		return classify.Result{Kind: classify.KindMetadata, Package: pkg, Version: v}
	}
	art := func(pkg, v, f string) classify.Result {
		return classify.Result{Kind: classify.KindArtifact, Package: pkg, Version: v, Filename: f}
	}
	classifytest.Run(t, pypi.Classifier{}, pypi.Type, map[string]classify.Result{
		"simple/six/":                                                   meta("pkg:pypi/six", ""),
		"simple/Airlock_Fixture.Hello/":                                 meta("pkg:pypi/airlock-fixture-hello", ""),
		"pypi/requests/json":                                            meta("pkg:pypi/requests", ""),
		"pypi/requests/2.32.3/json":                                     meta("pkg:pypi/requests", "2.32.3"),
		hashDir + "six-1.17.0-py2.py3-none-any.whl":                     art("pkg:pypi/six", "1.17.0", "six-1.17.0-py2.py3-none-any.whl"),
		hashDir + "six-1.17.0-py2.py3-none-any.whl.metadata":            meta("pkg:pypi/six", "1.17.0"),
		hashDir + "airlock_fixture_hello-1.1.0-py3-none-any.whl":        art("pkg:pypi/airlock-fixture-hello", "1.1.0", "airlock_fixture_hello-1.1.0-py3-none-any.whl"),
		hashDir + "numpy-2.1.0-1-cp312-cp312-manylinux_2_17_x86_64.whl": art("pkg:pypi/numpy", "2.1.0", "numpy-2.1.0-1-cp312-cp312-manylinux_2_17_x86_64.whl"),
		hashDir + "python-dateutil-2.8.2.tar.gz":                        art("pkg:pypi/python-dateutil", "2.8.2", "python-dateutil-2.8.2.tar.gz"),
		hashDir + "Django-5.0.1.tar.gz":                                 art("pkg:pypi/django", "5.0.1", "Django-5.0.1.tar.gz"),
		hashDir + "pywin32-306.zip":                                     art("pkg:pypi/pywin32", "306", "pywin32-306.zip"),
		hashDir + "torch-2.0.0+cpu-cp311-cp311-linux_x86_64.whl":        art("pkg:pypi/torch", "2.0.0+cpu", "torch-2.0.0+cpu-cp311-cp311-linux_x86_64.whl"),
		hashDir + "setuptools-0.6c11-py2.7.egg":                         art("pkg:pypi/setuptools", "0.6c11", "setuptools-0.6c11-py2.7.egg"),
		// Not a package request.
		"simple/":                     classify.Other,
		"simple/six":                  classify.Other,
		"simple/-six/":                classify.Other,
		"pypi/requests":               classify.Other,
		hashDir + "six.whl":           classify.Other,
		hashDir + "six-1.0-py3.whl":   classify.Other,
		hashDir + "six-1.17.0.exe":    classify.Other,
		hashDir + "noversion.tar.gz":  classify.Other,
		hashDir + "six-latest.tar.gz": classify.Other,
		hashDir + "x.egg":             classify.Other,
		"packages/":                   classify.Other,
		"other/six-1.0.tar.gz":        classify.Other,
	})
}

func TestNormalize(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Friendly-Bard": "friendly-bard", "FRIENDLY._BARD": "friendly-bard",
		"friendly__bard": "friendly-bard", "six": "six", "zope.interface": "zope-interface",
	} {
		if got := pypi.Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"simple/six/", hashDir + "six-1.17.0-py2.py3-none-any.whl", hashDir + "a-b-1.0.tar.gz", "pypi/x/1/json"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		classifytest.Invariants(t, pypi.Type, pypi.Classifier{}.Classify(path))
	})
}
