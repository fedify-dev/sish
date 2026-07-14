package httpmuxer

import (
	"fmt"
	"net/http"
	"path"
)

const rootStaticContentSecurityPolicy = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type indexOnlyFileSystem struct {
	http.FileSystem
}

func (fs indexOnlyFileSystem) Open(name string) (http.File, error) {
	file, err := fs.FileSystem.Open(name)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.IsDir() {
		return file, nil
	}

	index, err := fs.FileSystem.Open(path.Join(name, "index.html"))
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	_ = index.Close()
	return file, nil
}

func newRootStaticHandler(directory string, forceHTTPS bool, domain string, httpsPort int) http.Handler {
	files := http.FileServer(indexOnlyFileSystem{http.Dir(directory)})

	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", rootStaticContentSecurityPolicy)
		response.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		response.Header().Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")

		if forceHTTPS && request.TLS == nil {
			host := domain
			if httpsPort != 443 {
				host = fmt.Sprintf("%s:%d", domain, httpsPort)
			}
			target := *request.URL
			target.Scheme = "https"
			target.Host = host
			http.Redirect(response, request, target.String(), http.StatusFound)
			return
		}

		if request.TLS != nil {
			response.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		files.ServeHTTP(response, request)
	})
}
