package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// loadRollcall loads a rollcall file with the given options and the fixture firewall, system and
// network files.
func loadRollcall(t *testing.T, options string) (Config, error) {
	t.Helper()
	cfg, _, err := Load(files(t, "config rollcall\n"+options, fixtureFirewall, fixtureSystem, fixtureNetwork))
	return cfg, err
}

// TestTelegramURLDefault: without option telegram_url the daemon talks to the Bot API itself.
func TestTelegramURLDefault(t *testing.T) {
	if DefaultTelegramURL != "https://api.telegram.org" {
		t.Fatalf("DefaultTelegramURL = %q", DefaultTelegramURL)
	}
	cfg, err := loadRollcall(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TelegramURL != DefaultTelegramURL {
		t.Errorf("TelegramURL = %q without the option; want %q", cfg.TelegramURL, DefaultTelegramURL)
	}
	if cfg.TelegramCA != "" {
		t.Errorf("TelegramCA = %q without the option; want none", cfg.TelegramCA)
	}
}

// TestTelegramURLAccepted: an https root on a host name or an IP literal, with or without a port
// and a final slash, is read as written.
func TestTelegramURLAccepted(t *testing.T) {
	for _, u := range []string{
		"https://10.40.90.1:8793",
		"https://10.40.90.1:8793/",
		"https://relay.lab.example",
		"https://relay.lab.example:443",
		"https://[2001:db8::1]:8793",
		"https://api.telegram.org",
	} {
		cfg, err := loadRollcall(t, "\toption telegram_url '"+u+"'\n")
		if err != nil {
			t.Errorf("telegram_url %q refused: %v", u, err)
			continue
		}
		if cfg.TelegramURL != u {
			t.Errorf("telegram_url %q read as %q", u, cfg.TelegramURL)
		}
	}
}

// TestTelegramURLRefused: anything but an https root with a host refuses the configuration, so
// the token never goes in clear, to a URL that hides a credential, or under a path of another.
func TestTelegramURLRefused(t *testing.T) {
	for _, c := range []struct{ value, want string }{
		{"http://10.40.90.1:8793", "must use https"},
		{"ftp://10.40.90.1", "must use https"},
		{"10.40.90.1:8793", "must use https"},
		{"https://user:pass@10.40.90.1:8793", "user"},
		{"https://user@10.40.90.1", "user"},
		{"https://10.40.90.1:8793/telegram", "path"},
		{"https://10.40.90.1:8793/bot", "path"},
		{"https://10.40.90.1:8793//", "path"},
		{"https://10.40.90.1:8793?x=1", "query"},
		{"https://10.40.90.1:8793/?", "query"},
		{"https://10.40.90.1:8793#frag", "fragment"},
		{"https://10.40.90.1:8793/#", "fragment"},
		{"https://", "host"},
		{"https://:8793", "host"},
		{"https:///", "host"},
		{"https://10.40.90.1:0", "port"},
		{"https://10.40.90.1:70000", "port"},
		{"https://10.40.90.1:", "port"},
		{"https://bad_host.example", "host"},
		{"https://-relay.example", "host"},
		{"https://[fe80::1%25br-lan]:8793", "host"},
		{"https://10.40.90.1 :8793", "printable"},
		{"https://r\u00e9lay.example", "printable"},
		{"", "must use https"},
	} {
		cfg, err := loadRollcall(t, "\toption telegram_url '"+c.value+"'\n")
		if err == nil {
			t.Errorf("telegram_url %q accepted as %q", c.value, cfg.TelegramURL)
			continue
		}
		for _, w := range []string{"telegram_url", c.want} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("telegram_url %q: error %q does not say %q", c.value, err, w)
			}
		}
	}
}

// TestTelegramCAOption: option telegram_ca names a PEM file by its absolute path; a relative
// path, one with "." or ".." in it, a directory root, or one under /tmp, which anyone can write,
// refuses the configuration.
func TestTelegramCAOption(t *testing.T) {
	cfg, err := loadRollcall(t, "\toption telegram_url 'https://10.40.90.1:8793'\n\toption telegram_ca '/etc/rollcall-ca/lab-ca.pem'\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TelegramCA != "/etc/rollcall-ca/lab-ca.pem" {
		t.Errorf("TelegramCA = %q", cfg.TelegramCA)
	}
	for _, c := range []struct{ value, want string }{
		{"lab-ca.pem", "absolute"},
		{"./lab-ca.pem", "absolute"},
		{"/etc/../tmp/lab-ca.pem", "clean"},
		{"/etc/./lab-ca.pem", "clean"},
		{"/etc/rollcall-ca/", "clean"},
		{"/", "file"},
		{"/tmp/lab-ca.pem", "/tmp"},
		{"/tmp", "/tmp"},
		{"/etc/lab ca.pem", "printable"},
		{"", "absolute"},
	} {
		cfg, err := loadRollcall(t, "\toption telegram_ca '"+c.value+"'\n")
		if err == nil {
			t.Errorf("telegram_ca %q accepted as %q", c.value, cfg.TelegramCA)
			continue
		}
		for _, w := range []string{"telegram_ca", c.want} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("telegram_ca %q: error %q does not say %q", c.value, err, w)
			}
		}
	}
}

// uid is the owner the tests' files have, standing for root, which the code under test requires.
var uid = os.Getuid()

// srcDir is a directory for a telegram_ca source beside the package: t.TempDir is under /tmp on
// the Linux runner, and a source under /tmp is refused.
func srcDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(".", "telegram-ca-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	abs, err := filepath.Abs(d)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// testCA returns a self-signed CA certificate in PEM and its private key in PEM.
func testCA(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
}

func writeTemp(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestStageTelegramCA: root copies the certificates of option telegram_ca, and only them, to
// the run directory the jail already mounts, mode 0640, where the daemon reads them back.
func TestStageTelegramCA(t *testing.T) {
	ca1, _ := testCA(t, "lab CA one")
	ca2, _ := testCA(t, "lab CA two")
	src := writeTemp(t, srcDir(t), "lab-ca.pem", append(append([]byte("lab bundle\n"), ca1...), ca2...), 0o600)
	staged := filepath.Join(t.TempDir(), "telegram-ca.pem")
	if TelegramCAPath != "/var/run/rollcall-ca/telegram-ca.pem" || TelegramCADir != "/var/run/rollcall-ca" {
		t.Fatalf("the staged copy is at %q in %q; want /var/run/rollcall-ca/telegram-ca.pem", TelegramCAPath, TelegramCADir)
	}
	if err := StageTelegramCA(src, staged, uid); err != nil {
		t.Fatalf("StageTelegramCA: %v", err)
	}
	fi, err := os.Lstat(staged)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 || !fi.Mode().IsRegular() {
		t.Errorf("staged copy mode %v; want a regular file 0640", fi.Mode())
	}
	got, err := LoadTelegramCA(staged, uid)
	if err != nil {
		t.Fatalf("LoadTelegramCA: %v", err)
	}
	if want := string(ca1) + string(ca2); string(got) != want {
		t.Errorf("staged certificates differ from the source's:\n%s\nwant\n%s", got, want)
	}
	raw, _ := os.ReadFile(staged)
	if strings.Contains(string(raw), "lab bundle") {
		t.Error("text outside the certificates was copied")
	}

	// No telegram_ca: the copy is removed, so a daemon never trusts a CA the configuration
	// no longer names.
	if err := StageTelegramCA("", staged, uid); err != nil {
		t.Fatalf("StageTelegramCA without a source: %v", err)
	}
	if _, err := os.Lstat(staged); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the staged copy is still there without telegram_ca: %v", err)
	}
}

// TestStageTelegramCARefuses: a source with no certificate, with a private key, that cannot be
// read, or that does not parse refuses, says which, never shows its content, and leaves no
// staged copy behind, so the daemon refuses to start rather than trust an old CA.
func TestStageTelegramCARefuses(t *testing.T) {
	ca, key := testCA(t, "lab CA")
	dir := srcDir(t)
	broken := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("CANARY-123:abc not DER")})
	withHeaders := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte{1}})
	big := append(append([]byte{}, ca...), make([]byte, MaxTelegramCASize)...)
	for _, c := range []struct {
		name, src, want string
	}{
		{"no certificate", writeTemp(t, dir, "empty.pem", []byte("CANARY-123:abc\n"), 0o600), "no PEM certificate"},
		{"private key", writeTemp(t, dir, "key.pem", append(append([]byte{}, ca...), key...), 0o600), "PRIVATE KEY"},
		{"missing", filepath.Join(dir, "missing.pem"), "no such file"},
		{"directory", dir, "regular file"},
		{"not DER", writeTemp(t, dir, "broken.pem", broken, 0o600), "does not parse"},
		{"headers", writeTemp(t, dir, "headers.pem", withHeaders, 0o600), "headers"},
		{"too large", writeTemp(t, dir, "big.pem", big, 0o600), "larger than"},
	} {
		staged := filepath.Join(t.TempDir(), "telegram-ca.pem")
		if err := os.WriteFile(staged, ca, 0o640); err != nil {
			t.Fatal(err)
		}
		err := StageTelegramCA(c.src, staged, uid)
		if err == nil {
			t.Errorf("%s: staged", c.name)
			continue
		}
		for _, w := range []string{"telegram_ca", c.want} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q does not say %q", c.name, err, w)
			}
		}
		if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: error %q shows the file's content", c.name, err)
		}
		if _, err := os.Lstat(staged); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the old staged copy was left behind: %v", c.name, err)
		}
	}
}

// TestLoadTelegramCARefusesHostile: the staged copy is in a directory the daemon owns, so the
// daemon reads it as untrusted input: a regular file, not a link, writable by its owner alone,
// bounded, holding certificates only.
func TestLoadTelegramCARefusesHostile(t *testing.T) {
	ca, key := testCA(t, "lab CA")
	dir := t.TempDir()
	good := writeTemp(t, dir, "good.pem", ca, 0o640)
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, path, want string }{
		{"missing", filepath.Join(dir, "none.pem"), "no such file"},
		{"link", link, "regular file"},
		{"group writable", writeTemp(t, dir, "gw.pem", ca, 0o660), "writable by group or others"},
		{"no certificate", writeTemp(t, dir, "none2.pem", []byte("nothing\n"), 0o640), "no PEM certificate"},
		{"private key", writeTemp(t, dir, "key.pem", key, 0o640), "PRIVATE KEY"},
		{"too large", writeTemp(t, dir, "big.pem", append(append([]byte{}, ca...), make([]byte, MaxTelegramCASize)...), 0o640), "larger than"},
	} {
		if _, err := LoadTelegramCA(c.path, uid); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: LoadTelegramCA = %v; want an error saying %q", c.name, err, c.want)
		}
	}
	if _, err := LoadTelegramCA(good, uid); err != nil {
		t.Errorf("a good staged copy: %v", err)
	}
}
