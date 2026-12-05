package main

import (
	"fmt"
	"net/http"

	"github.com/TAIPANBOX/rollcall/internal/channel"
	"github.com/TAIPANBOX/rollcall/internal/config"
)

// telegramClient is the client rollcalld reaches the Bot API with: the guarded client for the
// host and port of option telegram_url alone, following no redirect, and, with option
// telegram_ca, the system roots with the certificates of the copy root staged at staged added
// (config.TelegramCAPath outside tests), taken only when that copy and its directory are owned
// by root (rootUID, 0 outside tests) and writable by nobody else. The daemon
// never reads the file telegram_ca names: the jail does not carry it, and root, which may
// read it, copies the certificates alone before each start (rollcall snapshot). A telegram_ca
// without a usable copy refuses the start, so the sender never runs trusting less than the
// configuration says.
func telegramClient(cfg config.Config, staged string, rootUID int) (*http.Client, error) {
	var ca []byte
	if cfg.TelegramCA != "" {
		var err error
		if ca, err = config.LoadTelegramCA(staged, rootUID); err != nil {
			return nil, fmt.Errorf("option telegram_ca is %s, but its copy cannot be used: %w; /etc/init.d/rollcall stages it as root before each start (rollcall snapshot), and its warning says why it did not", cfg.TelegramCA, err)
		}
	}
	return channel.TelegramClient(cfg.TelegramURL, ca)
}
