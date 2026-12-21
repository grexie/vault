package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVaultHandlerGzipWasm(t *testing.T) {
	h := VaultHandler()

	// Uncompressed request returns exact raw WASM bytes.
	rawReq := httptest.NewRequest(http.MethodGet, "/vault-worker.wasm", nil)
	rawRec := httptest.NewRecorder()
	h.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusOK {
		t.Fatalf("raw status=%d", rawRec.Code)
	}
	if rawRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("unexpected Content-Encoding without Accept-Encoding: %q", rawRec.Header().Get("Content-Encoding"))
	}
	if rawRec.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("missing Vary: Accept-Encoding")
	}
	if rawRec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected Cache-Control: no-cache, got %q", rawRec.Header().Get("Cache-Control"))
	}

	// Gzip request returns smaller compressed body whose gunzip matches raw bytes exactly.
	gzReq := httptest.NewRequest(http.MethodGet, "/vault-worker.wasm", nil)
	gzReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
	gzRec := httptest.NewRecorder()
	h.ServeHTTP(gzRec, gzReq)
	if gzRec.Code != http.StatusOK {
		t.Fatalf("gzip status=%d", gzRec.Code)
	}
	if gzRec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", gzRec.Header().Get("Content-Encoding"))
	}
	if gzRec.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("expected Content-Type: application/wasm, got %q", gzRec.Header().Get("Content-Type"))
	}
	if gzRec.Body.Len() >= rawRec.Body.Len()/2 {
		t.Fatalf("expected substantial gzip savings: gz=%d raw=%d", gzRec.Body.Len(), rawRec.Body.Len())
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzRec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer zr.Close()
	roundTrip, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	if !bytes.Equal(roundTrip, rawRec.Body.Bytes()) {
		t.Fatalf("gunzipped WASM does not match raw WASM bytes")
	}

	// HEAD with gzip returns no body.
	headReq := httptest.NewRequest(http.MethodHead, "/vault-worker.wasm", nil)
	headReq.Header.Set("Accept-Encoding", "gzip")
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Header().Get("Content-Encoding") != "gzip" || headRec.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD gzip response: code=%d enc=%q len=%d", headRec.Code, headRec.Header().Get("Content-Encoding"), headRec.Body.Len())
	}

	// gzip;q=0 must NOT receive gzip.
	noGzReq := httptest.NewRequest(http.MethodGet, "/vault-worker.wasm", nil)
	noGzReq.Header.Set("Accept-Encoding", "gzip;q=0")
	noGzRec := httptest.NewRecorder()
	h.ServeHTTP(noGzRec, noGzReq)
	if noGzRec.Code != http.StatusOK || noGzRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected uncompressed response for gzip;q=0, got code=%d enc=%q", noGzRec.Code, noGzRec.Header().Get("Content-Encoding"))
	}
}
