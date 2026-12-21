package web

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
)

//go:embed vault/*
var vaultAssets embed.FS

func precompressAsset(sub fs.FS, name string) []byte {
	raw, err := fs.ReadFile(sub, name)
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil
	}
	if _, err := gz.Write(raw); err != nil {
		return nil
	}
	if err := gz.Close(); err != nil {
		return nil
	}
	return buf.Bytes()
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		name, params, hasParams := strings.Cut(part, ";")
		if strings.TrimSpace(name) != "gzip" {
			continue
		}
		if !hasParams {
			return true
		}
		q := strings.TrimSpace(params)
		if strings.HasPrefix(q, "q=") {
			val := strings.TrimSpace(strings.TrimPrefix(q, "q="))
			if val == "0" || val == "0.0" || val == "0.00" || val == "0.000" {
				return false
			}
		}
		return true
	}
	return false
}

func VaultHandler() http.Handler {
	sub, _ := fs.Sub(vaultAssets, "vault")
	files := http.FileServer(http.FS(sub))
	legacy := Handler()
	wasmGzip := precompressAsset(sub, "vault-worker.wasm")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		switch r.URL.Path {
		case "/":
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/home.html"
			files.ServeHTTP(w, r2)
		case "/app", "/app/":
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/app.html"
			files.ServeHTTP(w, r2)
		case "/oauth/authorize", "/oauth/authorize/":
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/oauth.html"
			files.ServeHTTP(w, r2)
		case "/vault-worker.wasm":
			w.Header().Set("Vary", "Accept-Encoding")
			if len(wasmGzip) > 0 && acceptsGzip(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				w.Header().Set("Content-Type", "application/wasm")
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", strconv.Itoa(len(wasmGzip)))
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write(wasmGzip)
				}
				return
			}
			files.ServeHTTP(w, r)
		case "/wasm_exec.js", "/icon-192.png", "/icon-512.png", "/icon-180.png", "/favicon-32.png":
			legacy.ServeHTTP(w, r)
		case "/SKILL.md", "/skill.md":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			b, e := fs.ReadFile(sub, "SKILL.md")
			if e != nil {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		default:
			if strings.Contains(r.URL.Path, "/") && strings.Count(r.URL.Path, "/") > 1 {
				http.NotFound(w, r)
				return
			}
			files.ServeHTTP(w, r)
		}
	})
}
