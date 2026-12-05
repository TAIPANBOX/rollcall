Feature: Telegram through a relay, for a router with no internet
  A router that cannot reach api.telegram.org can still send: option telegram_url names a relay
  that speaks the Bot API (https://<host>[:port]/bot<token>/<method>), and option telegram_ca
  names a PEM file with the private CA that signed the relay's certificate. Certificates are
  still verified: the CA is added to the system roots, nothing is switched off.

  # @decided 2026-12-05: a lab router whose egress is closed sends its messages through a relay
  # on the lab's own host, at an IP address with a certificate from a private lab CA, instead of
  # api.telegram.org; the relay's address and CA are configuration, not code.

  @test:TestTelegramURLDefault
  Scenario: Without the option, rollcall talks to api.telegram.org
    Given /etc/config/rollcall has no option telegram_url
    When the configuration is loaded
    Then the Telegram root is https://api.telegram.org

  @test:TestTelegramURLAccepted
  Scenario: The relay is named by its address and port
    Given option telegram_url 'https://10.40.90.1:8793'
    When the configuration is loaded
    Then the Telegram root is https://10.40.90.1:8793
    And a host name, an IPv6 literal, a final slash or no port are accepted too

  @test:TestTelegramURLRefused
  Scenario: Anything but an https root with a host refuses the configuration
    Given option telegram_url is plain http, carries a user, a path, a query or a fragment,
      has no host, a port outside 1 to 65535, or a host that is not a name or an address
    When the configuration is loaded
    Then it is refused, and the error names telegram_url and the reason

  @test:TestTelegramClientAllowsOnlyItsHost @test:TestDaemonDefaultClientFollowsTelegramURL
  @test:TestTelegramClientFromConfig
  Scenario: Only the host of telegram_url is ever dialled
    Given option telegram_url names the relay
    When the sender calls the Bot API
    Then the request goes to the relay
    And a request to api.telegram.org is refused before any DNS lookup
    And with the default telegram_url, a request to the relay is refused the same way

  @test:TestTelegramClientPinsHostAndPort
  Scenario: Only the port of telegram_url is dialled on the relay's host
    Given option telegram_url names the relay at 10.40.90.1 on port 8793
    Then a request to another port of 10.40.90.1 is refused, even one whose certificate is trusted
    And a telegram_url without a port is reached on 443 and nowhere else

  @test:TestTelegramClientRefusesRedirects
  Scenario: The Telegram client follows no redirect
    Given the relay answers with a redirect, 302, 307 or 308
    When the sender calls the Bot API
    Then the redirect is refused, to another port and to another path of the relay alike
    And the token is sent once, to the relay, and nowhere else

  @test:TestTelegramCAOption @test:TestTelegramCAOutsideWritableDirs
  Scenario: telegram_ca is an absolute path outside the directories others or the daemon write
    Given option telegram_ca is a relative path, a path with "." or "..", or a path under /tmp,
      /var (which is /tmp on OpenWrt), /run, /dev, /proc, /sys or the daemon's /etc/rollcall
    When the configuration is loaded
    Then it is refused, and the error names telegram_ca

  @test:TestTelegramCANeedsARelay
  Scenario: A private CA never vouches for api.telegram.org
    Given option telegram_ca, and telegram_url left out or set to api.telegram.org
    When the configuration is loaded, or root stages the CA
    Then it is refused, and the error names telegram_url

  @test:TestTelegramClientAddsCAToSystemRoots @test:TestTelegramClientAllowsOnlyItsHost
  Scenario: The lab CA is added to the system roots and replaces nothing
    Given option telegram_ca names the lab CA
    Then the relay's certificate, signed by the lab CA, verifies
    And a certificate signed by a system root still verifies
    And a certificate signed by neither is refused as a TLS failure
    And without telegram_ca the relay's certificate is refused as a TLS failure

  @test:TestStageTelegramCA @test:TestSnapshotStagesTelegramCA
  Scenario: Root copies the certificates into a directory the daemon cannot write
    Given option telegram_ca names a PEM file with the lab CA
    When the service starts or reloads
    Then root copies its certificates, and nothing else, to /var/run/rollcall-ca/telegram-ca.pem, mode 0640
    And the daemon reads that copy inside its jail, and never the file the option names
    And without the option an old copy is removed

  @test:TestStageTelegramCAChecksTheSource @test:TestStageTelegramCANeverBlocks
  Scenario: Root takes a source only when root alone could have written it
    Given option telegram_ca names a file
    Then a file or a directory above it that is not root's, or that group or others may write, is refused
    And a link that resolves under /dev, /tmp or /var is refused
    And a FIFO or a link put in its place after the checks fails at once, without hanging the start

  @test:TestTelegramCACopyOutOfTheDaemonsReach @test:TestInitScriptHardening
  Scenario: A CA the daemon wrote itself is never trusted
    Given the daemon could write a CA of its own and crash, so procd starts it again
    Then the copy's directory is root:rollcall 0750 and mounted read-only in the jail
    And root refuses to stage into a directory anyone else may write
    And the daemon refuses a copy or a directory that is not root's, or that others may write

  @test:TestStageTelegramCARefuses @test:TestTelegramClientFromConfig @test:TestTelegramClientRefusesBadCA
  Scenario: A CA file that holds no certificate refuses the start
    Given option telegram_ca names a file with no certificate, a private key, an unreadable
      path or certificates that do not parse
    When the service starts
    Then no copy is left, the warning names telegram_ca and shows none of the file
    And rollcalld refuses to start, naming telegram_ca and rollcall snapshot

  @test:TestLoadTelegramCARefusesHostile
  Scenario: The daemon reads the copy as untrusted input
    Given the copy the daemon reads
    Then a link, a file others may write, an oversized file or one with a private key is refused

  @test:TestInitScriptHardening @test:TestRootCAsOnlyAddedToSystemRoots
  Scenario: The sandbox and the TLS rules stay as they were
    Given the init script and the Go sources
    Then the jail mounts only fixed paths, never a path from the configuration
    And a changed copy of telegram_ca restarts the daemon at reload
    And RootCAs is set in internal/channel/guard.go alone, to the system roots with telegram_ca added
    And no code sets ServerName, DialTLS or DialTLSContext
