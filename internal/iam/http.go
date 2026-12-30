package iam

import (
	"bytes"
	"io"
	"net/http"
	"time"
)

// NewHTTPTransport uses the private management listener with the issuer host.
func NewHTTPTransport(base, host string) Transport { return httpTransport{base: base, host: host} }

type httpTransport struct{ base, host string }

func (t httpTransport) Do(method, path string, header http.Header, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(method, t.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = header
	req.Host = t.host
	req.Header.Set("x-zitadel-instance-host", t.host)
	client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, err
}
