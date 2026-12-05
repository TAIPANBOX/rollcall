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

  @test:TestTelegramCAOption
  Scenario: telegram_ca is an absolute path outside /tmp
    Given option telegram_ca is a relative path, a path with "." or "..", or a path under /tmp
    When the configuration is loaded
    Then it is refused, and the error names telegram_ca

  @test:TestTelegramClientAddsCAToSystemRoots @test:TestTelegramClientAllowsOnlyItsHost
  Scenario: The lab CA is added to the system roots and replaces nothing
    Given option telegram_ca names the lab CA
    Then the relay's certificate, signed by the lab CA, verifies
    And a certificate signed by a system root still verifies
    And a certificate signed by neither is refused as a TLS failure
    And without telegram_ca the relay's certificate is refused as a TLS failure

  @test:TestStageTelegramCA @test:TestSnapshotStagesTelegramCA
  Scenario: Root copies the certificates into the jail's run directory
    Given option telegram_ca names a PEM file with the lab CA
    When the service starts or reloads
    Then root copies its certificates, and nothing else, to /var/run/rollcall/telegram-ca.pem, mode 0640
    And the daemon reads that copy inside its jail, and never the file the option names
    And without the option an old copy is removed

  @test:TestStageTelegramCARefuses @test:TestTelegramClientFromConfig @test:TestTelegramClientRefusesBadCA
  Scenario: A CA file that holds no certificate refuses the start
    Given option telegram_ca names a file with no certificate, a private key, an unreadable
      path or certificates that do not parse
    When the service starts
    Then no copy is left, the warning names telegram_ca and shows none of the file
    And rollcalld refuses to start, naming telegram_ca and rollcall snapshot

  @test:TestLoadTelegramCARefusesHostile
  Scenario: The daemon reads the copy as untrusted input
    Given the copy lies in a directory the daemon owns
    Then a link, a file others may write, an oversized file or one with a private key is refused

  @test:TestInitScriptHardening @test:TestRootCAsOnlyAddedToSystemRoots
  Scenario: The sandbox and the TLS rules stay as they were
    Given the init script and the Go sources
    Then the jail mounts only fixed paths, never a path from the configuration
    And a changed copy of telegram_ca restarts the daemon at reload
    And RootCAs is set in internal/channel/guard.go alone, to the system roots with telegram_ca added
