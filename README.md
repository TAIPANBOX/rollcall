<div align="center">

![rollcall: the routers of one OpenWrt site watch each other, and the one still online tells you](docs/banner.svg)

# rollcall

The routers of one OpenWrt site exchange signed heartbeats and keep a signed roster and history.
When one goes down, reboots, upgrades or loses the internet, a router that is still online tells
your Telegram chat, once per incident.

[![ci](https://github.com/TAIPANBOX/rollcall/actions/workflows/ci.yml/badge.svg)](https://github.com/TAIPANBOX/rollcall/actions/workflows/ci.yml)
![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-2dd4bf)
![Go 1.27](https://img.shields.io/badge/Go-1.27-4493f8)
![status: release candidate](https://img.shields.io/badge/status-1.0.0--rc5-e3b341)
![license MIT](https://img.shields.io/badge/license-MIT-9aa7b8)

</div>

![Three routers exchange heartbeats; one goes silent and comes back; the sender tells the chat in one line](docs/hero.svg)

**Release candidate [1.0.0-rc5](https://github.com/TAIPANBOX/rollcall/releases/tag/v1.0.0-rc5)**
of 2026-12-30, from a signed apk feed for OpenWrt 25.12, with packages for seven architectures.

This page describes `main`, which rc5 was tagged from. Since rc4, an update taken before a restart is no
longer told as news after it. Since rc3, messages can go through a Bot API
relay of your own (`telegram_url`, `telegram_ca`), and a firewall rule that already holds what the
configuration needs stays where it is. Since rc2, `rollcall attest --nonce` gives an outside auditor a statement of the
router's state signed over the auditor's own nonce ([docs/attest.md](docs/attest.md)), and a return
to an older OpenWrt release is told as a downgrade.

## The problem

A router that dies cannot report its own death. A site often has several routers: a gateway,
access points, mesh nodes. When one of them fails, the owner finds out late, from someone else.

## What it does

- **Runs on the routers themselves**: no server, no cloud service besides the chat. [How](docs/how-it-works.md)
- **The router still online tells you**, and another takes over when the sender is down. [Who sends](docs/how-it-works.md#who-sends)
- **One message per incident**: start and end merged, late records absorbed, acknowledgements spread with the heartbeats. [One incident](docs/how-it-works.md#one-incident-one-message)
- **Says what happened**: a planned reboot, a crash or power cut, an upgrade or a downgrade with old and new version, a lost link while up, the internet or WAN down, and the uplink's DNS down. [Kinds](docs/how-it-works.md#what-kind-of-incident-it-was)
- **A flapping uplink is one message**: one router's link changes within 30 s are one line, at the start and at the end of an outage. [One incident](docs/how-it-works.md#one-incident-one-message)
- **Tells you after a total outage**, with start, end and length. [After an outage](docs/how-it-works.md#when-nobody-could-reach-telegram)
- **Quiet at night if you want**: within `option quiet_hours '23:00-07:00'` messages arrive at once, without a sound. [Quiet hours](docs/how-it-works.md#who-sends)
- **No false alarm from one router's cut-off view**: others are asked before a router is called silent. [Asking first](docs/how-it-works.md#noticing-a-silent-router)
- **Trusts no single router**: a signed roster, admin, backup and recovery code, keys bound to the roster, signed histories held by every router. [Security](docs/security.md)
- **Its own sandbox**: its own seccomp filter, no capabilities, no root-only configuration read. [Sandbox](docs/security.md#the-sandbox)

What leaves the site: the site name, router names, event types, times and OpenWrt versions.
rollcall never sends links and never asks you to do anything; a message from the bot that does is
not from rollcall.

## How this differs from the usual ways

![Five usual ways to watch routers, and what rollcall does instead](docs/compare.svg)

<details>
<summary>The same as a table</summary>

| The usual way | rollcall | Why it matters |
|---|---|---|
| A monitoring server polls the routers: one more machine, down with the site, sees only reachable or not | The routers watch each other and the one still online reports; no server | Nothing extra to run, and a whole-site outage is still told afterwards with its span |
| A cloud ping checks the public address | Every router inside the site is watched, access points and mesh nodes included | A failed access point behind the gateway is seen, and so is a short reboot |
| A failover protocol moves an address to a spare device | rollcall tells you, and says why | You learn about the failure instead of it being hidden |
| A watchdog reboots a router that lost its connection | rollcall reports, and tells a planned reboot from a crash, an upgrade and a lost link | You know what happened, not only that something did |
| Tools that share data between mesh nodes trust every node | The roster and every router's history are signed; a router that shows two histories is proven | One compromised router cannot rewrite what happened |
</details>

## How it works

![Heartbeats over the LAN, signed records on every router, the same rule chooses the sender, one message per incident](docs/how-it-works.svg)

- **Heartbeats** every 5 s over the LAN, sealed and signed; a router silent for 30 s is noticed.
- **Signed records**: the roster, and one history chain per router, copied to every router.
- **One sender**, chosen by the same rule on every router: no server, no vote.
- **One line per incident**, oldest first, plain text.

![Two reboots on 2026-10-23 as a time line, and the one chat line each gave](docs/timeline.svg)

Every step, with a drawing for each: [docs/how-it-works.md](docs/how-it-works.md).

## Measured

![The three test routers, a Flint 2 and two Beryl AX, with the same measurements beside each](docs/routers.svg)

1.0.0-rc1 from the signed feed on three routers, 2026-10-23. On 2026-10-30 and 31 the same routers
ran internal builds of `main` (rc92 to rc97) behind a test uplink that cut, flapped, delayed and
dropped their uplink traffic.

- **Footprint**: 12.6 to 15.5 MB resident, 0.14 to 0.15% of one core, 65 to 80 KB of state on
  flash; the package is 4.9 MB to download and 11 MiB installed.
- **Sandbox**: uid 1660, `NoNewPrivs: 1`, `Seccomp: 2` on every thread, every capability set empty,
  the same after each reboot.
- **Reboots**: a forced one and a clean one, one chat line each, back after 39 s and 45 s,
  confirmed by 2 of 2.
- **Outages**: on rc97 a WAN that flapped and then stayed down, and both uplinks down, two messages
  each, the start and the end; on rc92, when the sender lost its internet, another router took
  over sending within 30 to 60 s.
- **DNS and quiet hours** on rc93: a 5-minute DNS cut told 55 to 70 s in; all 19 messages of a
  night arrived without a sound.

How each figure was taken: [docs/measured.md](docs/measured.md).

## Next to hermes-openwrt

![One Flint 2 runs Hermes Agent and rollcall side by side; memory and installed size to scale](docs/with-hermes.svg)

[hermes-openwrt](https://github.com/TAIPANBOX/hermes-openwrt) is an AI agent as an OpenWrt service:
you ask it to look at or change a router. rollcall tells you, without being asked, when a router of
the site goes down. Both ran on the same Flint 2 through two reboots. Each needs its own Telegram
bot.

## Install

![Install: trust the signed feed, apk add, create the group, add the others, roles, the token, bind the chat, check](docs/install-flow.svg)

OpenWrt 25.12 with apk on each router, and a bot token from @BotFather that no other program
uses. `aarch64_cortex-a53` has run on three hardware routers and `x86_64` on three virtual ones;
every other target builds and passes the tests.
For an AI agent, with a check after every step: [docs/agent-install.md](docs/agent-install.md).

**1. Trust the feed** on every router. The sum must be
`1dd696c7afce0464688a5106229723f60c8cfb9bd2f6ec296ee5fec24f57ff39`; if not, delete the file and
stop. apk then checks every package and the index against this key, with no `--allow-untrusted`
([docs/feed.md](docs/feed.md)).

```sh
wget -O /etc/apk/keys/rollcall.pem https://taipanbox.github.io/rollcall/rollcall.pem
sha256sum /etc/apk/keys/rollcall.pem
echo "https://taipanbox.github.io/rollcall/25.12/$(cat /etc/apk/arch)/packages.adb" >> /etc/apk/repositories.d/customfeeds.list
```

**2. Install** on every router. It pulls in `procd-ujail`, `procd-seccomp` and `ca-bundle`; the
service is enabled, not started. `luci-app-rollcall` is optional and pulls in `luci-base`.

```sh
apk update && apk add rollcall
```

**3. Create the group**, in an SSH session on the first router. `init` prints the recovery code
once: write it on paper and keep it offline; it is the only way back if both admin routers are
lost. Messages start with the site name (`home`, or `option site` in `/etc/config/rollcall`).

```sh
uci set rollcall.main.sender='1' && uci commit rollcall   # on every router that will send
rollcall init --name gateway
/etc/init.d/rollcall start
```

**4. Add the others.** `rollcall invite` on the first router prints a join code, good once for 10
minutes. `join` reads it from standard input, never from its command line, where any process
could read it.

```sh
/etc/init.d/rollcall start
rollcall join --name ap-office        # paste the code when asked
```

**5. Roles**, on the first router: a backup admin, and the routers that may send.

```sh
rollcall roles backup -- ap-office
rollcall roles sender -- gateway
```

**6. The bot token**, for each sender, from a file on your machine over standard input;
`set-token` reads it from its environment, never from an argument.

```sh
ssh root@gateway 'IFS= read -r TELEGRAM_ROLLCALL_TOKEN && export TELEGRAM_ROLLCALL_TOKEN && rollcall set-token' < token.txt
```

**7. Bind the chat.** `rollcall bind-telegram` on the sender prints a code; send exactly that code
to your bot in a private chat within 10 minutes. Other chats are ignored. **8. Check:**
`rollcall status` lists the members, the sender and the sandbox, and
`grep -E 'NoNewPrivs|Seccomp|^Uid' /proc/$(pidof rollcalld)/status` shows `NoNewPrivs: 1`,
`Seccomp: 2` and uid 1660.

<details>
<summary>All commands, building it yourself, removing it</summary>

| Command | Where | What it does |
|---|---|---|
| `rollcall init` | the first router | creates the group; prints the recovery code once |
| `rollcall invite` | an admin | opens a join window for 10 minutes and prints the join code |
| `rollcall join` | a new router | joins with the code, read from standard input |
| `rollcall roles <role> -- <router>` | an admin | `sender`, `primary`, `backup` or `none` |
| `rollcall remove -- <router>` | an admin | removes a router; the group key rotates |
| `rollcall rotate` | an admin | a new group key now |
| `rollcall set-token` | a sender | stores the bot token from `TELEGRAM_ROLLCALL_TOKEN` |
| `rollcall bind-telegram` | a sender | prints the code that binds the chat |
| `rollcall admin takeover` | the backup admin | takes over when the primary is gone |
| `rollcall admin recover` | any router | the recovery code, read from standard input |
| `rollcall status` | any router | members, sender, incidents, sandbox; `--json` for scripts |
| `rollcall attest --nonce <hex>` | any router, as root | a statement of its state signed over your nonce, for an outside check; writes nothing ([format](docs/attest.md)) |

`rollcall help` lists every command and option. To build the packages yourself:
`make apk luci VERSION=<version>` (Go 1.27 and Docker). To remove rollcall:

```sh
apk del luci-app-rollcall rollcall    # only rollcall if the LuCI app is not installed
rm -rf /etc/rollcall /var/run/rollcall /var/run/rollcalld /var/run/rollcall-ca /etc/config/rollcall*
sed -i '/^rollcall:/d' /etc/passwd /etc/shadow /etc/group
```

**A router with no internet** can send through a relay that speaks the Bot API, such as one on
a lab host. Name its root and, for a certificate from a private CA, the CA's PEM file; the CA
is added to the system roots for Telegram only, and nothing else is ever dialled:

```sh
uci set rollcall.main.telegram_url='https://10.40.90.1:8793'   # https, host and port, no path
uci set rollcall.main.telegram_ca='/etc/rollcall-ca/lab-ca.pem' # absolute, root's, not under /tmp or /var
uci commit rollcall && /etc/init.d/rollcall restart
```

`telegram_ca` needs a relay in `telegram_url`: a private CA never vouches for api.telegram.org.
The file, and every directory above it, must be root's and writable by nobody else, outside
`/tmp`, `/var`, `/run`, `/dev`, `/proc`, `/sys` and `/etc/rollcall`. At every start root copies
the certificates, and only them, to `/var/run/rollcall-ca/telegram-ca.pem`, in a directory the
daemon can read but not write; a file with no certificate stops the start with a warning naming
`telegram_ca`. The relay is reached at its exact host and port, and no redirect is followed.

`apk del` stops the service and removes its firewall rules. `/etc/rollcall` holds the router's
keys and, on a sender, the bot token. If you remove a sender for good, revoke its token in
@BotFather too.
</details>

## How it was proven

![From the tests to the routers: tests, simulator, gates, mutation, reproducible builds, the lab, the release candidate](docs/proof.svg)

- **Tests**: 946 tests and 965 subtests pass on the head of `main`, 94.6% of the statements of
  `internal/` covered (2026-11-01); 72 scenarios in plain words, each bound to a test.
- **Simulator**: virtual routers under random faults; 200 seeds on every push, 1000 clean.
- **Gates with teeth**: 19 gates, each made to fail on a planted copy of its fault, 128 cases.
- **Mutation testing**: bugs planted in the product code, and the share the tests catch.
- **Reproducible and attested**: two arm64 builds byte-identical; every release file attested.
- **A lab run on three routers** found four defects the tests had not; each now has a gate.
- **Virtual routers in separate networks**, each with its own DHCP: a cut power, a pulled WAN cable,
  an upstream internet cut and a planned reboot, each told as what it was.
- **A test uplink on the lab routers**: degraded links, flapping WANs, DNS cuts and cuts of two
  hours; five defects in how an outage is told came out of it (one outage in up to six messages, a
  DNS cut that was never told, a later outage stretched back to old pieces, a start told twice, a
  flap into an outage in three messages), each fixed in `main` and run again on a later build.

Details: [docs/testing.md](docs/testing.md) and [docs/reports/v1-report.md](docs/reports/v1-report.md).

## Documents

| | |
|---|---|
| [docs/how-it-works.md](docs/how-it-works.md) | heartbeats, the kind of incident, one message, who sends, clocks |
| [docs/security.md](docs/security.md) | threats, the roster and admins, signed history, keys, sandbox, feed |
| [docs/testing.md](docs/testing.md) | scenarios, simulator, gates, mutation, builds, the lab run |
| [docs/measured.md](docs/measured.md) | what ran on routers and in CI, and what it printed |
| [docs/agent-install.md](docs/agent-install.md) | the install as an AI agent runs it, with a check after each step |
| [docs/feed.md](docs/feed.md) | the signed apk feed: the key, how a release reaches it |
| [docs/attest.md](docs/attest.md) | `rollcall attest`: the signed bytes, how to verify them, a test vector |
| [docs/superpowers/specs](docs/superpowers/specs/) | the design and the security architecture |
| [docs/lab/runbook.md](docs/lab/runbook.md) | the lab runbook for the three test routers |
| [packaging/README.md](packaging/README.md) | what the package installs, the filter, the jail, the snapshot |
| [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) | reporting a vulnerability, changing the code |

## The OpenWrt family

Packages that run on the OpenWrt router itself. Each works alone.

- [hermes-openwrt](https://github.com/TAIPANBOX/hermes-openwrt): Hermes Agent as a native OpenWrt
  service, no Docker, with a LuCI page and Telegram.
- [openwrt-mcp](https://github.com/TAIPANBOX/openwrt-mcp): an MCP server on the router: seventeen
  tools under standing policies, and config changes that roll back unless confirmed.
- [openwrt-llm-gateway](https://github.com/TAIPANBOX/openwrt-llm-gateway): the house's model servers
  behind one name on the router, with a key per device.
- [rollcall](https://github.com/TAIPANBOX/rollcall): the routers of one site watch each other and
  report an outage through whichever of them is still online.
- [netryx](https://github.com/TAIPANBOX/netryx): a home network console: which device went where,
  and rules, time limits and quarantine for it.
