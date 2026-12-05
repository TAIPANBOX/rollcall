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

// telegramCAName is the staged copy's name.
const telegramCAName = "telegram-ca.pem"

// TelegramCADir is the directory root stages the copy of option telegram_ca in, and
// TelegramCAPath the copy.
const (
	TelegramCADir  = "/var/run/rollcall-ca"
	TelegramCAPath = TelegramCADir + "/" + telegramCAName
)

// beforeOpen runs between the checks of a CA file and its open; tests replace it.
var beforeOpen = func(string) {}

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

// writableRoots are directories a telegram_ca may not be in: on OpenWrt /var is /tmp, which
// anyone can write, /run, /dev, /proc and /sys are the kernel's or tmpfs, and /etc/rollcall is
// the daemon's state directory, which it writes. /var holds the copy root stages as well
// (TelegramCADir), so root never takes a file the daemon may have written for one it vouches for.
var writableRoots = []string{"/tmp", "/var", "/run", "/dev", "/proc", "/sys", "/etc/rollcall"}

// underWritable returns the entry of writableRoots that p is or lies under, or "".
func underWritable(p string) string {
	for _, r := range writableRoots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return r
		}
	}
	return ""
}

// checkTelegramCA accepts the absolute, clean path of a file outside writableRoots. What the
// file holds, and who could have written it, root checks when it stages the copy
// (StageTelegramCA).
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
	}
	if r := underWritable(p); r != "" {
		return bad("may not be under " + r + ", which others or the daemon can write (on OpenWrt /var is /tmp)")
	}
	return nil
}

// isDefaultTelegram reports whether raw is the Bot API itself (api.telegram.org, or none set),
// whose certificate the system roots verify and no private CA may vouch for.
func isDefaultTelegram(raw string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Hostname(), "api.telegram.org")
}

// checkTelegramCAWithURL refuses a telegram_ca without a relay to vouch for.
func checkTelegramCAWithURL(ca, telegramURL string) error {
	if ca != "" && isDefaultTelegram(telegramURL) {
		return fmt.Errorf("telegram_ca %q is for a relay, and telegram_url names api.telegram.org, which the system roots verify; set telegram_url to the relay's root or leave telegram_ca out", ca)
	}
	return nil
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
	if err := checkTelegramCAWithURL(cfg.TelegramCA, cfg.TelegramURL); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return cfg.TelegramCA, nil
}

// StageTelegramCA is root's half of option telegram_ca. With src empty it removes the staged
// copy, so the daemon never trusts a CA the configuration no longer names. Otherwise it takes
// src only when nobody but root could have written it: the path, resolved through its links,
// lies outside writableRoots, and every directory above it is owned by root and not writable
// by group or others (trustedDirs). It opens the file without following a link and without
// waiting (a FIFO never blocks it), and the open file must be a regular file owned by root,
// writable by nobody else, at most MaxTelegramCASize bytes. It takes its certificates and only
// them (certificatesOnly) and writes them to staged as root writes the snapshot: a new file,
// mode 0640, the directory's group, renamed over staged; the directory of staged must be root's
// and writable by nobody else, as the init script makes TelegramCADir, so the daemon cannot
// replace the copy. Any failure removes the old copy, so the daemon refuses to start rather
// than trust an old CA. No error shows the file's content. rootUID is the owner taken for
// root: 0 outside tests.
func StageTelegramCA(src, staged string, rootUID int) error {
	if src == "" {
		return removeStaged(staged)
	}
	data, err := readSource(src, staged, rootUID)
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

// readSource is StageTelegramCA's read of src.
func readSource(src, staged string, rootUID int) ([]byte, error) {
	if err := checkTelegramCA(src); err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(src)
	if err != nil {
		return nil, err
	}
	if r := underWritable(resolved); r != "" {
		return nil, fmt.Errorf("resolves to %s, and it may not be under %s, which others or the daemon can write", resolved, r)
	}
	if err := trustedDirs(filepath.Dir(resolved), rootUID, false); err != nil {
		return nil, err
	}
	if err := trustedDirs(filepath.Dir(staged), rootUID, true); err != nil {
		return nil, fmt.Errorf("the copy's directory: %w (/etc/init.d/rollcall makes %s root:rollcall 0750)", err, TelegramCADir)
	}
	return readCAFile(resolved, nil, rootUID)
}

// trustedDirs requires dir, and with all every directory above it as well, to be a directory
// (not a link) owned by root (uid 0, or rootUID) and not writable by group or others.
func trustedDirs(dir string, rootUID int, only bool) error {
	for d := dir; ; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory (%v)", d, fi.Mode().Type())
		}
		if err := ownedByRoot(d, fi, rootUID); err != nil {
			return err
		}
		if only || d == filepath.Dir(d) {
			return nil
		}
	}
}

// ownedByRoot requires fi, of path, to be owned by root and writable by nobody else.
func ownedByRoot(path string, fi fs.FileInfo, rootUID int) error {
	uid, ok := ownerOf(fi)
	switch {
	case !ok:
		return fmt.Errorf("%s: its owner cannot be read", path)
	case uid != 0 && uid != rootUID:
		return fmt.Errorf("%s is not owned by root (uid %d)", path, uid)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s is mode %04o: writable by group or others", path, fi.Mode().Perm())
	}
	return nil
}

// LoadTelegramCA is the daemon's half: it reads the copy root staged, and takes it only as root
// left it: the copy a regular file (not a link) owned by root and writable by nobody else, in a
// directory owned by root and writable by nobody else (TelegramCADir, which the jail mounts
// read-only), at most MaxTelegramCASize bytes, holding certificates only. So a daemon that
// wrote a CA of its own anywhere it can write is never trusted on its next start. rootUID is
// the owner taken for root: 0 outside tests. It returns the certificates as PEM.
func LoadTelegramCA(path string, rootUID int) ([]byte, error) {
	data, err := loadStaged(path, rootUID)
	if err == nil {
		data, err = certificatesOnly(data)
	}
	if err != nil {
		return nil, fmt.Errorf("the staged copy of telegram_ca %s: %w", path, err)
	}
	return data, nil
}

func loadStaged(path string, rootUID int) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	}
	if err := trustedDirs(filepath.Dir(path), rootUID, true); err != nil {
		return nil, err
	}
	return readCAFile(path, fi, rootUID)
}

// readCAFile opens path without following a link and without waiting, and reads it only when
// the open file is a regular file owned by root, writable by nobody else, at most
// MaxTelegramCASize bytes, and, when was is given, the file was describes.
func readCAFile(path string, was fs.FileInfo, rootUID int) ([]byte, error) {
	beforeOpen(path)
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	case was != nil && !os.SameFile(was, fi):
		return nil, errors.New("replaced while it was opened")
	case fi.Size() > MaxTelegramCASize:
		return nil, fmt.Errorf("larger than %d bytes", MaxTelegramCASize)
	}
	if err := ownedByRoot(path, fi, rootUID); err != nil {
		return nil, err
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
