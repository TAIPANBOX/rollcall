package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/rollcall/internal/channel"
	"github.com/TAIPANBOX/rollcall/internal/config"
)

// TestTelegramClientFromConfig: rollcalld builds its Telegram client from option telegram_url
// and the copy of option telegram_ca root staged beside the snapshot. The relay is reached and
// its certificate verified against the staged CA; a telegram_ca whose copy is missing refuses
// the start; without the options the relay's host is refused.
func TestTelegramClientFromConfig(t *testing.T) {
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	t.Cleanup(relay.Close)
	srcDir, err := os.MkdirTemp(".", "telegram-ca-") // outside /tmp, which a telegram_ca may not be under
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	if srcDir, err = filepath.Abs(srcDir); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(srcDir, "lab-ca.pem")
	if err := os.WriteFile(src, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(t.TempDir(), "telegram-ca.pem")
	uid := os.Getuid()
	if err := config.StageTelegramCA(src, staged, uid); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := config.Config{TelegramURL: relay.URL, TelegramCA: src}
	hc, err := telegramClient(cfg, staged, uid)
	if err != nil {
		t.Fatalf("telegramClient: %v", err)
	}
	if err := channel.NewTelegram(relay.URL, "123:abc", 1, hc).Ping(ctx); err != nil {
		t.Errorf("getMe through the relay with the staged CA: %v", err)
	}

	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := telegramClient(cfg, staged, uid); err == nil || !strings.Contains(err.Error(), "telegram_ca") || !strings.Contains(err.Error(), "rollcall snapshot") {
		t.Errorf("telegram_ca set and no staged copy: %v; want the start refused, naming telegram_ca and rollcall snapshot", err)
	}

	def, err := telegramClient(config.Config{TelegramURL: config.DefaultTelegramURL}, staged, uid)
	if err != nil {
		t.Fatalf("telegramClient with the defaults: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	req, _ := http.NewRequestWithContext(ctx2, http.MethodGet, relay.URL, nil)
	resp, err := def.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "host not allowed") {
		t.Errorf("the default client reached the relay: %v; want the host refused", err)
	}
	if channel.TelegramBaseURL != config.DefaultTelegramURL {
		t.Errorf("channel.TelegramBaseURL %q and config.DefaultTelegramURL %q differ", channel.TelegramBaseURL, config.DefaultTelegramURL)
	}
}
