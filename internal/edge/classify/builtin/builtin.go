// Package builtin is the registry of the day-one classifiers: Go, Cargo,
// PyPI, RubyGems and npm (PRD §12, D3). An ecosystem added by the
// expansion track adds its classifier here and nowhere else (ARCH-ECO-2).
package builtin

import (
	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/cargo"
	"github.com/michaelwinser/airlock/internal/edge/classify/gem"
	"github.com/michaelwinser/airlock/internal/edge/classify/golang"
	"github.com/michaelwinser/airlock/internal/edge/classify/npm"
	"github.com/michaelwinser/airlock/internal/edge/classify/pypi"
)

// Registry returns the day-one classifiers, keyed by PURL type.
func Registry() classify.Registry {
	return classify.Registry{
		npm.Type:    npm.Classifier{},
		pypi.Type:   pypi.Classifier{},
		golang.Type: golang.Classifier{},
		cargo.Type:  cargo.Classifier{},
		gem.Type:    gem.Classifier{},
	}
}
