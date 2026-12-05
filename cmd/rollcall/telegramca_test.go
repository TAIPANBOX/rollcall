package main

import (
	"bytes"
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

	"github.com/TAIPANBOX/rollcall/internal/config"
)

// labCA returns a self-signed CA certificate, PEM.
func labCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// caDir is a folder for a test's telegram_ca outside /tmp, which config refuses: t.TempDir is
// under /tmp on Linux (the CI runner), so the folder goes beside the package instead.
func caDir(t *testing.T) string {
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

// TestSnapshotStagesTelegramCA: rollcall snapshot, run by root before every start, also copies
// the certificates of option telegram_ca beside the snapshot, where the jailed daemon reads
// them; a telegram_ca that holds no certificate fails the command and leaves no copy, so the
// daemon refuses to start; without the option an old copy is removed. The snapshot itself is
// written either way.
func TestSnapshotStagesTelegramCA(t *testing.T) {
	cfgPath := snapshotFiles(t, snapshotNetwork)
	ca := filepath.Join(caDir(t), "lab-ca.pem")
	caPEM := labCA(t)
	if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := func(options string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte("config rollcall 'main'\n"+options), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	snap := filepath.Join(t.TempDir(), "snapshot.json")
	staged := filepath.Join(t.TempDir(), "telegram-ca.pem")
	var out, errb bytes.Buffer
	c := &cli{stdout: &out, stderr: &errb, configPath: cfgPath, snapshotPath: snap, caPath: staged, rootUID: os.Getuid()}

	rc("\toption telegram_url 'https://10.40.90.1:8793'\n\toption telegram_ca '" + ca + "'\n")
	if code := c.run([]string{"snapshot"}); code != 0 {
		t.Fatalf("rollcall snapshot with telegram_ca: exit %d, %q", code, errb.String())
	}
	got, err := config.LoadTelegramCA(staged, os.Getuid())
	if err != nil {
		t.Fatalf("no staged copy of telegram_ca: %v", err)
	}
	if !bytes.Equal(got, caPEM) {
		t.Errorf("staged %q; want the CA certificate", got)
	}

	if err := os.WriteFile(ca, []byte("CANARY-123:abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := c.run([]string{"snapshot"}); code != 1 {
		t.Fatalf("rollcall snapshot with a telegram_ca holding no certificate: exit %d; want 1", code)
	}
	if !strings.Contains(errb.String(), "telegram_ca") || strings.Contains(errb.String(), "CANARY") {
		t.Errorf("error %q; want it to name telegram_ca and show none of the file", errb.String())
	}
	if _, err := os.Lstat(staged); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an old copy survived a telegram_ca with no certificate: %v", err)
	}
	if _, err := config.ReadSnapshot(snap, filepath.Dir(cfgPath)); err != nil {
		t.Errorf("the snapshot was not written: %v", err)
	}

	if err := os.WriteFile(staged, caPEM, 0o640); err != nil {
		t.Fatal(err)
	}
	rc("")
	errb.Reset()
	if code := c.run([]string{"snapshot"}); code != 0 {
		t.Fatalf("rollcall snapshot without telegram_ca: exit %d, %q", code, errb.String())
	}
	if _, err := os.Lstat(staged); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a copy is left without telegram_ca: %v", err)
	}
}
