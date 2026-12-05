package config

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultTelegramURL is the root of the Bot API rollcall talks to when option telegram_url is
// not set. internal/channel names the same (channel.TelegramBaseURL).
const DefaultTelegramURL = "https://api.telegram.org"

// MaxTelegramCASize bounds the file option telegram_ca names, and the copy root stages.
const MaxTelegramCASize = 256 << 10

// telegramCAName is the staged copy's name, in the directory of the snapshot.
const telegramCAName = "telegram-ca.pem"

// checkTelegramURL accepts the root of a Bot API: https, a host (a DNS name or an IP literal
// without a zone), an optional port, and nothing else. No user or password, no path but "/", no
// query and no fragment: the token goes into the path after this root (/bot<token>/<method>),
// so anything more would either hide a credential in UCI or send the token under someone
// else's path.
func checkTelegramURL(raw string) error {
	bad := func(why string) error { return fmt.Errorf("telegram_url %q %s", raw, why) }
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return bad("may contain only printable ASCII without spaces")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("is not a valid URL; it must use https (https://host or https://host:port)")
	}
	switch {
	case u.Scheme != "https" || u.Opaque != "":
		return bad("must use https (https://host or https://host:port)")
	case u.User != nil:
		return bad("may not carry a user or password")
	case u.RawQuery != "" || u.ForceQuery:
		return bad("may not carry a query")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return bad("may not carry a fragment")
	case u.Hostname() == "":
		return bad("needs a host")
	case u.Path != "" && u.Path != "/":
		return bad("may not carry a path; the Bot API methods go under the root it names")
	}
	if strings.HasSuffix(u.Host, ":") {
		return bad("needs a port from 1 to 65535 after the colon")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return bad("needs a port from 1 to 65535")
		}
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" {
			return bad("names a host with a zone; give a global or private address")
		}
		return nil
	}
	if strings.Contains(h, "%") || !validHostname(h) {
		return bad("does not name a valid host")
	}
	return nil
}

// checkTelegramCA accepts the absolute, clean path of a file outside /tmp, which anyone can
// write. What the file holds is checked by root when it stages the copy (StageTelegramCA).
func checkTelegramCA(p string) error {
	bad := func(why string) error { return fmt.Errorf("telegram_ca %q %s", p, why) }
	for i := 0; i < len(p); i++ {
		if p[i] <= ' ' || p[i] >= 0x7f {
			return bad("may contain only printable ASCII without spaces")
		}
	}
	switch {
	case !filepath.IsAbs(p):
		return bad("must be an absolute path")
	case filepath.Clean(p) != p:
		return bad("must be a clean path (no '.', '..', double or final '/')")
	case p == "/":
		return bad("must name a file")
	case p == "/tmp" || strings.HasPrefix(p, "/tmp/"):
		return bad("may not be under /tmp, which anyone can write")
	}
	return nil
}

// TelegramCAStaged is where root stages the certificates of option telegram_ca: beside the
// snapshot, in the run directory the init script makes and the jail mounts
// (/var/run/rollcall/telegram-ca.pem beside SnapshotPath).
func TelegramCAStaged(snapshotPath string) string {
	return filepath.Join(filepath.Dir(snapshotPath), telegramCAName)
}

// TelegramCAOption reads option telegram_ca from the rollcall file at path, checked; "" when
// it is not set or the file does not exist.
func TelegramCAOption(path string) (string, error) {
	secs, err := parseFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	cfg, err := fromSections(secs)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if cfg.TelegramCA == "" {
		return "", nil
	}
	if err := checkTelegramCA(cfg.TelegramCA); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return cfg.TelegramCA, nil
}

// StageTelegramCA is root's half of option telegram_ca. With src empty it removes the staged
// copy, so the daemon never trusts a CA the configuration no longer names. Otherwise it reads
// src (a regular file, at most MaxTelegramCASize bytes), takes its certificates and only them
// (certificatesOnly), and writes them to staged as root writes the snapshot: a new file, mode
// 0640, the directory's group, renamed over staged. Any failure removes the old copy, so the
// daemon refuses to start rather than trust an old CA. No error shows the file's content.
func StageTelegramCA(src, staged string) error {
	if src == "" {
		return removeStaged(staged)
	}
	data, err := readCAFile(src, false)
	if err == nil {
		data, err = certificatesOnly(data)
	}
	if err == nil {
		err = writeRootFile(staged, ".telegram-ca-*", data, SnapshotMode)
	}
	if err != nil {
		err = fmt.Errorf("telegram_ca %s: %w", src, err)
		if rmErr := removeStaged(staged); rmErr != nil {
			return fmt.Errorf("%w; and the old copy at %s could not be removed: %v", err, staged, rmErr)
		}
		return err
	}
	return nil
}

// LoadTelegramCA is the daemon's half: it reads the copy root staged, as untrusted input, since
// it lies in a directory the daemon owns: a regular file (not a link), writable by its owner
// alone, at most MaxTelegramCASize bytes, holding certificates only. It returns them as PEM.
func LoadTelegramCA(path string) ([]byte, error) {
	data, err := readCAFile(path, true)
	if err == nil {
		data, err = certificatesOnly(data)
	}
	if err != nil {
		return nil, fmt.Errorf("the staged copy of telegram_ca %s: %w", path, err)
	}
	return data, nil
}

// readCAFile reads a CA file of at most MaxTelegramCASize bytes. strict is the daemon's read of
// the staged copy: no link, and nobody but the owner may write it.
func readCAFile(path string, strict bool) ([]byte, error) {
	stat := os.Stat
	if strict {
		stat = os.Lstat
	}
	fi, err := stat(path)
	if err != nil {
		return nil, err
	}
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	case strict && fi.Mode().Perm()&0o022 != 0:
		return nil, fmt.Errorf("mode %04o: writable by group or others", fi.Mode().Perm())
	case fi.Size() > MaxTelegramCASize:
		return nil, fmt.Errorf("larger than %d bytes", MaxTelegramCASize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(fi, ofi) {
		return nil, errors.New("replaced while it was opened")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxTelegramCASize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxTelegramCASize {
		return nil, fmt.Errorf("larger than %d bytes", MaxTelegramCASize)
	}
	return data, nil
}

// certificatesOnly returns the PEM CERTIFICATE blocks of data, each one parsed by crypto/x509,
// encoded again with nothing between them. Text outside the blocks is dropped. Any other block
// (a private key above all), a block with headers, or one that does not parse refuses the
// whole file, as does a file without a certificate. The errors name the block's type and
// number, never its bytes.
func certificatesOnly(data []byte) ([]byte, error) {
	var out bytes.Buffer
	n := 0
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		n++
		switch {
		case b.Type != "CERTIFICATE":
			return nil, fmt.Errorf("PEM block %d is a %s block; telegram_ca takes certificates only", n, safeType(b.Type))
		case len(b.Headers) != 0:
			return nil, fmt.Errorf("PEM block %d carries headers; telegram_ca takes plain certificates only", n)
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, fmt.Errorf("certificate %d does not parse", n)
		}
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes}); err != nil {
			return nil, err
		}
	}
	if n == 0 {
		return nil, errors.New("holds no PEM certificate")
	}
	return out.Bytes(), nil
}

// safeType is a PEM block type fit for an error: printable ASCII, at most 32 bytes.
func safeType(t string) string {
	if len(t) > 32 {
		return "unnamed"
	}
	for i := 0; i < len(t); i++ {
		if t[i] < ' ' || t[i] >= 0x7f {
			return "unnamed"
		}
	}
	return t
}

func removeStaged(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
