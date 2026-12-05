//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestTelegramCAOutsideWritableDirs: on OpenWrt /var is /tmp, so a telegram_ca under /var, /tmp,
// /run, /dev, /proc or /sys could be written by anyone or by the daemon, and so could one under
// the daemon's state directory /etc/rollcall; each refuses the configuration, the staged copy's
// own path included.
func TestTelegramCAOutsideWritableDirs(t *testing.T) {
	for _, p := range []string{
		"/var/run/rollcall/x.pem", "/var/tmp/x.pem", "/var/run/rollcall-ca/telegram-ca.pem", TelegramCAPath,
		"/dev/shm/x.pem", "/run/x.pem", "/proc/self/environ", "/sys/kernel/x", "/etc/rollcall/x.pem", "/var",
	} {
		cfg, err := loadRollcall(t, "\toption telegram_url 'https://10.40.90.1:8793'\n\toption telegram_ca '"+p+"'\n")
		if err == nil {
			t.Errorf("telegram_ca %q accepted as %q", p, cfg.TelegramCA)
			continue
		}
		if !strings.Contains(err.Error(), "telegram_ca") || !strings.Contains(err.Error(), "may not be under") {
			t.Errorf("telegram_ca %q: error %q does not say it may not be under that directory", p, err)
		}
	}
	for _, p := range []string{"/etc/rollcall-ca/lab-ca.pem", "/etc/ssl/lab-ca.pem", "/root/lab-ca.pem"} {
		if _, err := loadRollcall(t, "\toption telegram_url 'https://10.40.90.1:8793'\n\toption telegram_ca '"+p+"'\n"); err != nil {
			t.Errorf("telegram_ca %q refused: %v", p, err)
		}
	}
}

// TestTelegramCANeedsARelay: a private CA is for a relay; with telegram_url left at, or set to,
// api.telegram.org, telegram_ca refuses the configuration, so a lab CA can never vouch for the
// real Bot API host.
func TestTelegramCANeedsARelay(t *testing.T) {
	for _, url := range []string{"", "\toption telegram_url 'https://api.telegram.org'\n",
		"\toption telegram_url 'https://API.Telegram.org:443/'\n"} {
		_, err := loadRollcall(t, url+"\toption telegram_ca '/etc/rollcall-ca/lab-ca.pem'\n")
		if err == nil || !strings.Contains(err.Error(), "telegram_ca") || !strings.Contains(err.Error(), "telegram_url") {
			t.Errorf("telegram_ca with %q: %v; want it refused, naming telegram_url", url, err)
		}
	}
	rc := writeTemp(t, t.TempDir(), "rollcall", []byte("config rollcall\n\toption telegram_ca '/etc/rollcall-ca/lab-ca.pem'\n"), 0o644)
	if _, err := TelegramCAOption(rc); err == nil || !strings.Contains(err.Error(), "telegram_url") {
		t.Errorf("TelegramCAOption with the default telegram_url: %v; want it refused", err)
	}
}

// TestStageTelegramCAChecksTheSource: root stages a source only when nobody but root could
// have written it: the path resolved through its links stays out of the writable directories,
// and the file and every directory above it are root's and not writable by group or others.
func TestStageTelegramCAChecksTheSource(t *testing.T) {
	ca, _ := testCA(t, "lab CA")
	good := srcDir(t)
	writeTemp(t, good, "ca.pem", ca, 0o644)

	open := srcDir(t)
	writeTemp(t, open, "ca.pem", ca, 0o644)
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	gw := writeTemp(t, srcDir(t), "ca.pem", ca, 0o664)
	link := filepath.Join(srcDir(t), "ca.pem")
	if err := os.Symlink("/dev/null", link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, src string
		owner     int
		want      string
	}{
		{"a directory others may write", filepath.Join(open, "ca.pem"), uid, "writable by group or others"},
		{"a file the group may write", gw, uid, "writable by group or others"},
		{"a link to /dev", link, uid, "may not be under /dev"},
		{"a file not root's", filepath.Join(good, "ca.pem"), uid + 1, "not owned by root"},
	} {
		staged := filepath.Join(t.TempDir(), "telegram-ca.pem")
		err := StageTelegramCA(c.src, staged, c.owner)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "telegram_ca") {
			t.Errorf("%s: StageTelegramCA = %v; want it refused saying %q", c.name, err, c.want)
		}
		if _, statErr := os.Lstat(staged); statErr == nil {
			t.Errorf("%s: a copy was staged", c.name)
		}
	}
	if err := StageTelegramCA(filepath.Join(good, "ca.pem"), filepath.Join(t.TempDir(), "telegram-ca.pem"), uid); err != nil {
		t.Errorf("a root-owned source in root-owned directories: %v", err)
	}
}

// TestStageTelegramCANeverBlocks: the source is opened without following a link and without
// waiting, and the open file itself must be a regular file: a FIFO swapped in after the checks
// fails at once instead of hanging the init script and hotplug, which run rollcall snapshot
// without a timeout.
func TestStageTelegramCANeverBlocks(t *testing.T) {
	ca, _ := testCA(t, "lab CA")
	dir := srcDir(t)
	src := writeTemp(t, dir, "ca.pem", ca, 0o644)
	was := beforeOpen
	t.Cleanup(func() { beforeOpen = was })
	beforeOpen = func(p string) {
		if p != src {
			return
		}
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(p, 0o644); err != nil {
			t.Error(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- StageTelegramCA(src, filepath.Join(t.TempDir(), "telegram-ca.pem"), uid) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("a FIFO swapped in: %v; want it refused as not a regular file", err)
		}
	case <-time.After(3 * time.Second):
		// Release the open that hangs, so the test binary can end.
		if f, err := os.OpenFile(src, os.O_WRONLY, 0); err == nil {
			f.Close()
		}
		<-done
		t.Fatal("StageTelegramCA hung on a FIFO swapped in after its checks")
	}

	// A link swapped in after the checks is not followed either.
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	other := writeTemp(t, srcDir(t), "other.pem", ca, 0o644)
	beforeOpen = func(p string) {
		if p != src {
			return
		}
		_ = os.Remove(p)
		if err := os.Symlink(other, p); err != nil {
			t.Error(err)
		}
	}
	writeTemp(t, dir, "ca.pem", ca, 0o644)
	if err := StageTelegramCA(src, filepath.Join(t.TempDir(), "telegram-ca.pem"), uid); err == nil {
		t.Error("a link swapped in after the checks was followed")
	}
}

// TestTelegramCACopyOutOfTheDaemonsReach: the copy lies in a directory root makes for it, which
// the daemon cannot write: root refuses to stage into a directory group or others may write,
// and the daemon refuses a copy, or a directory, that is not root's or that others may write.
// A daemon that wrote a CA of its own there and crashed would otherwise trust it when procd
// started it again.
func TestTelegramCACopyOutOfTheDaemonsReach(t *testing.T) {
	ca, _ := testCA(t, "lab CA")
	src := writeTemp(t, srcDir(t), "ca.pem", ca, 0o644)

	openRun := t.TempDir()
	if err := os.Chmod(openRun, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := StageTelegramCA(src, filepath.Join(openRun, "telegram-ca.pem"), uid); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("staging into a directory the daemon's group may write: %v; want it refused", err)
	}
	if err := StageTelegramCA(src, filepath.Join(t.TempDir(), "telegram-ca.pem"), uid+1); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("staging into a directory not root's: %v; want it refused", err)
	}

	run := t.TempDir()
	staged := writeTemp(t, run, "telegram-ca.pem", ca, 0o640)
	if _, err := LoadTelegramCA(staged, uid+1); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("a copy not root's: %v; want it refused", err)
	}
	if err := os.Chmod(run, 0o730); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTelegramCA(staged, uid); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a copy in a directory the daemon's group may write: %v; want it refused", err)
	}
	if err := os.Chmod(run, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTelegramCA(staged, uid); err != nil {
		t.Errorf("a root-owned copy in a root:rollcall 0750 directory: %v", err)
	}
}
