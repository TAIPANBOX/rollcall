package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// getBounded makes one GET through hc, bounded so a run against a client that dials out ends
// quickly.
func getBounded(hc *http.Client, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	return err
}

// TestDaemonDefaultClientFollowsTelegramURL: a daemon given a TelegramURL and no client of its
// own guards the host of that URL, not api.telegram.org.
func TestDaemonDefaultClientFollowsTelegramURL(t *testing.T) {
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(relay.Close)
	f := newFixture(t, true, false)
	h := start(t, f.dir, func(o *Options) { o.TelegramURL, o.HTTP = relay.URL, nil })

	// The relay's host is allowed; its test certificate is not trusted, so the call fails there.
	err := getBounded(h.d.o.HTTP, relay.URL+"/bot"+canary+"/getMe")
	if err == nil || strings.Contains(err.Error(), "host not allowed") {
		t.Errorf("the relay named by TelegramURL: %v; want it dialled (and its certificate refused)", err)
	}
	if err := getBounded(h.d.o.HTTP, "https://api.telegram.org/bot"+canary+"/getMe"); err == nil || !strings.Contains(err.Error(), "host not allowed") {
		t.Errorf("api.telegram.org while TelegramURL names the relay: %v; want the host refused", err)
	}
}
