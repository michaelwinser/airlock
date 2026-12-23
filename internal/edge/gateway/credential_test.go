package gateway

import (
	"net/http"
	"testing"
)

// FuzzCredential: any Authorization header is handled without panicking,
// and a header that is present is never reported as absent (ARCH-SEC-5).
func FuzzCredential(f *testing.F) {
	for _, s := range []string{"", "Basic cGF5bWVudHN+YjE6eA==", "Bearer app~1", "app~1", "Basic !!!", "Digest x", "Basic ", "Bearer", "%zz", "team%2Fapi"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		h := http.Header{}
		h.Set("Authorization", v)
		_, present, err := credential(h)
		if h.Get("Authorization") != "" && !present {
			t.Fatalf("header %q reported as absent", v)
		}
		if !present && err != nil {
			t.Fatalf("absent credential with error %v", err)
		}
	})
}
