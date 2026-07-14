package httpmuxer

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootStaticHandlerServesLandingFilesOverHTTPS(t *testing.T) {
	directory := t.TempDir()
	writeRootStaticFixture(t, directory, "index.html", "<h1>Fedify tunnel</h1>")
	writeRootStaticFixture(t, directory, "logo.svg", "<svg></svg>")
	handler := newRootStaticHandler(directory, true, "fedify.com.es", 443)

	for _, test := range []struct {
		path        string
		contentType string
		body        string
	}{
		{"/", "text/html", "Fedify tunnel"},
		{"/logo.svg", "image/svg+xml", "<svg>"},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://fedify.com.es"+test.path, nil)
			request.TLS = &tls.ConnectionState{}
			response := httptest.NewRecorder()

			handler.ServeHTTP(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d", response.Code)
			}
			if !strings.HasPrefix(response.Header().Get("Content-Type"), test.contentType) {
				t.Errorf("expected content type %q, got %q", test.contentType, response.Header().Get("Content-Type"))
			}
			if !strings.Contains(response.Body.String(), test.body) {
				t.Errorf("expected body to contain %q", test.body)
			}
			assertRootStaticSecurityHeaders(t, response.Header())
		})
	}
}

func TestRootStaticHandlerRedirectsHTTPToHTTPS(t *testing.T) {
	directory := t.TempDir()
	writeRootStaticFixture(t, directory, "index.html", "Fedify tunnel")
	handler := newRootStaticHandler(directory, true, "fedify.com.es", 8443)
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/report?url=test", nil)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusFound {
		t.Fatalf("expected status 302, got %d", response.Code)
	}
	if location := response.Header().Get("Location"); location != "https://fedify.com.es:8443/report?url=test" {
		t.Errorf("unexpected redirect location: %q", location)
	}
	assertRootStaticSecurityHeaders(t, response.Header())
}

func TestRootStaticHandlerDoesNotListDirectories(t *testing.T) {
	directory := t.TempDir()
	writeRootStaticFixture(t, directory, "index.html", "Fedify tunnel")
	writeRootStaticFixture(t, directory, "private/notes.txt", "not public through a listing")
	handler := newRootStaticHandler(directory, false, "fedify.com.es", 443)
	request := httptest.NewRequest(http.MethodGet, "https://fedify.com.es/private/", nil)
	request.TLS = &tls.ConnectionState{}
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("expected status 404, got %d", response.Code)
	}
	if strings.Contains(response.Body.String(), "notes.txt") {
		t.Error("directory listing exposed a file name")
	}
}

func writeRootStaticFixture(t *testing.T, directory string, name string, content string) {
	t.Helper()
	filename := filepath.Join(directory, name)
	if err := os.MkdirAll(filepath.Dir(filename), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertRootStaticSecurityHeaders(t *testing.T, header http.Header) {
	t.Helper()
	for name, expected := range map[string]string{
		"Content-Security-Policy":      rootStaticContentSecurityPolicy,
		"Cross-Origin-Resource-Policy": "same-origin",
		"Permissions-Policy":           "camera=(), geolocation=(), microphone=()",
		"Referrer-Policy":              "no-referrer",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
	} {
		if actual := header.Get(name); actual != expected {
			t.Errorf("expected %s %q, got %q", name, expected, actual)
		}
	}
}
