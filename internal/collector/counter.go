package collector

import (
	"net/http"

	"github.com/google/go-github/v80/github"
)

// apiCallCounter wraps an http.RoundTripper and counts requests.
// It is not safe for concurrent use — create one per CollectRepo invocation.
type apiCallCounter struct {
	base  http.RoundTripper
	count int
}

func (c *apiCallCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	c.count++
	return c.base.RoundTrip(req)
}

// newCountingClient returns a new *github.Client that shares src's transport
// chain (including auth) but routes every request through an apiCallCounter.
// Read counter.count after the operation to get the exact call tally.
func newCountingClient(src *github.Client) (*github.Client, *apiCallCounter) {
	underlying := src.Client() // shallow clone of the internal *http.Client
	base := underlying.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	counter := &apiCallCounter{base: base}
	underlying.Transport = counter
	dst := github.NewClient(underlying)
	baseURL := *src.BaseURL
	uploadURL := *src.UploadURL
	dst.BaseURL = &baseURL
	dst.UploadURL = &uploadURL
	return dst, counter
}
