package channel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/rollcall/internal/deliver"
)

// relayAt is a fake Bot API relay over TLS with a certificate for 127.0.0.1 signed by a private
// CA of its own, as the lab's relay has one for 10.40.90.1 signed by the lab CA.
type relayAt struct {
	srv  *httptest.Server
	ca   []byte // the CA certificate, PEM
	pool *x509.CertPool
	hits atomic.Int32
	// answer, when set, answers in place of the Bot API's {"ok":true}.
	answer atomic.Pointer[http.HandlerFunc]
}

func newRelay(t *testing.T, name string) *relayAt {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "relay"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	r := &relayAt{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool()}
	r.pool.AddCert(caCert)
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		if a := r.answer.Load(); a != nil {
			(*a)(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	r.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// getWith makes one GET through hc, bounded so a red run against a client that dials out
// ends quickly.
func getWith(hc *http.Client, url string) error {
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

// TestTelegramClientAllowsOnlyItsHost: the Telegram client dials the host of telegram_url and
// nothing else. With telegram_url naming the relay, api.telegram.org is refused before any DNS
// lookup; with the default, the relay is refused.
func TestTelegramClientAllowsOnlyItsHost(t *testing.T) {
	relay := newRelay(t, "lab CA")
	hc, err := TelegramClient(relay.srv.URL, relay.ca)
	if err != nil {
		t.Fatalf("TelegramClient(relay): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := NewTelegram(relay.srv.URL, canary, 42, hc).Ping(ctx); err != nil {
		t.Fatalf("getMe through the relay: %v", err)
	}
	if n := relay.hits.Load(); n != 1 {
		t.Fatalf("the relay got %d requests; want 1", n)
	}
	for _, u := range []string{"https://api.telegram.org/bot" + canary + "/getMe", "https://149.154.167.220/bot" + canary + "/getMe"} {
		if err := getWith(hc, u); !errors.Is(err, errHostNotAllowed) {
			t.Errorf("the relay's client reached %s: %v; want the host refused", u, err)
		}
	}

	def, err := TelegramClient(TelegramBaseURL, nil)
	if err != nil {
		t.Fatalf("TelegramClient(default): %v", err)
	}
	for _, u := range []string{relay.srv.URL + "/bot" + canary + "/getMe", "https://10.40.90.1:8793/bot" + canary + "/getMe"} {
		if err := getWith(def, u); !errors.Is(err, errHostNotAllowed) {
			t.Errorf("the default client reached %s: %v; want the host refused", u, err)
		}
	}

	// Without telegram_ca the relay's private CA is not trusted: the call ends as a TLS failure.
	bare, err := TelegramClient(relay.srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewTelegram(relay.srv.URL, canary, 42, bare).Ping(ctx); !errors.Is(err, deliver.ErrTLS) {
		t.Errorf("getMe to the relay without its CA: %v; want deliver.ErrTLS", err)
	}
}

// TestTelegramClientAddsCAToSystemRoots: telegram_ca adds to the system roots and replaces
// nothing: a server whose CA is among the system roots still verifies, and one signed by
// neither does not.
func TestTelegramClientAddsCAToSystemRoots(t *testing.T) {
	system := newRelay(t, "a system root")
	relay := newRelay(t, "lab CA")
	stranger := newRelay(t, "nobody's CA")
	was := systemRoots
	t.Cleanup(func() { systemRoots = was })
	systemRoots = func() (*x509.CertPool, error) { return system.pool.Clone(), nil }

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, c := range []struct {
		name string
		srv  *relayAt
		ok   bool
	}{{"the telegram_ca relay", relay, true}, {"a server of a system root", system, true}, {"a server of neither", stranger, false}} {
		// One client per server, each with the relay's CA as telegram_ca: the client is pinned
		// to the address of its telegram_url.
		hc, err := TelegramClient(c.srv.srv.URL, relay.ca)
		if err != nil {
			t.Fatalf("TelegramClient: %v", err)
		}
		err = NewTelegram(c.srv.srv.URL, canary, 42, hc).Ping(ctx)
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v; want it verified", c.name, err)
		case !c.ok && !errors.Is(err, deliver.ErrTLS):
			t.Errorf("%s: %v; want deliver.ErrTLS", c.name, err)
		}
	}
}

// TestTelegramClientRefusesBadCA: a telegram_ca with no certificate, or system roots that
// cannot be read, refuse the client instead of giving one that trusts less or more than asked;
// so does a URL without a host.
func TestTelegramClientRefusesBadCA(t *testing.T) {
	if _, err := TelegramClient("https://10.40.90.1:8793", []byte("no certificate here\n")); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a CA with no certificate: %v; want it refused", err)
	}
	was := systemRoots
	t.Cleanup(func() { systemRoots = was })
	systemRoots = func() (*x509.CertPool, error) { return nil, errors.New("no system store") }
	relay := newRelay(t, "lab CA")
	if _, err := TelegramClient("https://10.40.90.1:8793", relay.ca); err == nil || !strings.Contains(err.Error(), "system") {
		t.Errorf("unreadable system roots: %v; want it refused", err)
	}
	systemRoots = was
	if _, err := TelegramClient("https://", nil); err == nil {
		t.Error("a telegram_url with no host gave a client")
	}
}

// bundle is the PEM of the CAs of several relays, as one telegram_ca file.
func bundle(rs ...*relayAt) []byte {
	var b []byte
	for _, r := range rs {
		b = append(b, r.ca...)
	}
	return b
}

// TestTelegramClientPinsHostAndPort: the Telegram client dials the host and port of
// telegram_url and no other port of that host, even one whose certificate it would trust.
func TestTelegramClientPinsHostAndPort(t *testing.T) {
	relay := newRelay(t, "lab CA")
	other := newRelay(t, "another lab CA")
	hc, err := TelegramClient(relay.srv.URL, bundle(relay, other))
	if err != nil {
		t.Fatal(err)
	}
	if err := getWith(hc, other.srv.URL+"/bot"+canary+"/getMe"); !errors.Is(err, errHostNotAllowed) {
		t.Errorf("the relay's host on another port: %v; want it refused", err)
	}
	if n := other.hits.Load(); n != 0 {
		t.Errorf("the other port got %d requests", n)
	}
	if err := getWith(hc, relay.srv.URL+"/bot"+canary+"/getMe"); err != nil {
		t.Errorf("the relay itself: %v", err)
	}
	// The default port of https is the port of a telegram_url without one.
	def, err := TelegramClient("https://10.40.90.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := getWith(def, "https://10.40.90.1:8793/bot"+canary+"/getMe"); !errors.Is(err, errHostNotAllowed) {
		t.Errorf("port 8793 with telegram_url on 443: %v; want it refused", err)
	}
}

// TestTelegramClientRefusesRedirects: the Bot API never redirects, and a 307 or 308 would send
// the token in the path again, so the Telegram client follows no redirect at all: not to
// another port of the relay's host, and not to another path of the relay itself.
func TestTelegramClientRefusesRedirects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		relay := newRelay(t, "lab CA")
		other := newRelay(t, "another lab CA")
		for _, target := range []*relayAt{other, relay} {
			to := target.srv.URL + "/elsewhere"
			redirect := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/elsewhere" {
					return
				}
				http.Redirect(w, req, to, code)
			})
			relay.answer.Store(&redirect)
			hc, err := TelegramClient(relay.srv.URL, bundle(relay, other))
			if err != nil {
				t.Fatal(err)
			}
			before := relay.hits.Load()
			err = NewTelegram(relay.srv.URL, canary, 42, hc).Ping(ctx)
			if !errors.Is(err, errRedirectRefused) {
				t.Errorf("%d to %s: %v; want the redirect refused", code, to, err)
			}
			noCanary(t, err)
			if n := other.hits.Load(); n != 0 {
				t.Errorf("%d: the other port got %d requests", code, n)
			}
			if n := relay.hits.Load() - before; n != 1 {
				t.Errorf("%d to %s: the relay got %d requests; want 1, the redirect not followed", code, to, n)
			}
		}
	}
}
