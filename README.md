# LegalWall Core

[Русская версия](README.ru.md)

LegalWall is a network filter that works at the system level. This repository holds the open core
of its macOS version: the part that makes every decision about connections. The core works as a
Network Extension content filter.

For each new connection on the Mac, the filter determines whether it may go through the network the
Mac is on (a direct connection) or only through the secure connection that another program sets up.
A connection that would go the wrong way is closed.

## What this repository contains

Everything the filter decides is here, together with its tests. The apps built on the core,
LegalWall Lite and the extended version of LegalWall, add their windows, their settings and the
extras of each edition.

Not included:

- the apps' interface, texts and icons, licensing, updates and the apps' own servers;
- the extras of the extended version, which plug in through `FilterAddOn`:
  - Split routing;
  - blocking a site whose country does not meet its condition (part of External IP Address);
  - Current connections;
  - Traffic statistics;
- any list of sites: the lists are the user's own.

## What the filter does

The user chooses one of two list modes:

| Mode | Listed addresses | All other addresses |
|---|---|---|
| White List | let through whatever the way | only through the secure connection |
| Black List | only through the secure connection | let through whatever the way |

Always Blocked holds the programs and addresses that are closed whatever the way, the secure
connection included. It is part of the core; among the apps, only the extended version offers it.

A rule for an address applies to every program alike. Programs are named only in Always Blocked.

The order in which these rules and their exceptions apply is given in
[The order of decisions](#the-order-of-decisions).

## What LegalWall does not do

- It passes no traffic through servers of its own and collects none.
- It does not change the device's IP address.
- It creates no connection of its own to carry traffic: the secure connection is set up by another
  program.
- What the filter keeps on disk never leaves the device.

## What the core does not do

- It does nothing with a connection but let it through or close it.
- It sets no routes, relays no connections and answers no name lookups. Split routing, which the
  extended version adds, sets system routes for the addresses that go by a direct connection.
- The core makes no request to the internet but one: if a proxy server in macOS's settings is
  given by name, the core learns its address with an ordinary name lookup through macOS. It opens
  sockets for four purposes only:
  - to ask macOS which interface a route takes;
  - to receive macOS's messages about changes to routes and addresses (a routing socket);
  - to learn the network's NAT64 prefix from macOS;
  - to check that connections to a proxy server on the Mac itself reach the filter.

  In the first three, nothing is sent to the network.

## What is kept on disk

The filter keeps its files in the folder the app names (`FilterEnvironment.folder`). The folder is
closed to other users of the Mac.

| File | Contents |
|---|---|
| `config.json` | the settings the app sent |
| `memory.json` | what the filter has learned: the programs of the secure connection, the user's answers about them, and their servers' addresses with ports |
| `guarded.json` | the sockets that system rules guard, for the filter that takes over after an update |
| `lineage.json` | which running program launched which, for the rules that apply to launched programs |
| `looked-up-names.json` | the names under which macOS's lookups returned each address; limited in size |
| `log/` | the blocked connections of the last 30 days, one file of JSON lines per day |
| `running` | the filter's process ID while it filters |

## Known limits

- **Starting the filter.** When the filter is installed or updated, macOS tells programs that the
  network has changed; some programs of the secure connection reconnect in response, and for up to
  a minute sites may not open through the secure connection.
- **Updates.** While the filter is being updated, connections go unfiltered for a few seconds.
  Those opened during that time stay unseen by the filter until they close.
- **Pause.** A direct connection opened while the filter is paused for a set time is judged again,
  as a new one, once the pause is over, when it next sends data. After the filter is turned off
  with no end time, there is no such check.
- **List changes.** Right after a list changes, one request may fail. A site refused many times in
  a row may open only after macOS forgets the refusals.
- **Black List: name servers after a drop.** In Black List mode, for up to a minute after the
  secure connection drops, lookups sent by a direct connection to a name server that programs used
  through it do not get through; other name servers work at once. This keeps listed names from
  leaving by a direct connection through sockets opened earlier.
- **White List: UDP sockets.** In White List mode, a UDP socket that sends datagrams to different
  addresses and has already sent them through the secure connection is guarded as a whole. While
  the secure connection is down, and for addresses that the program of the secure connection routes
  outside it, the socket's datagrams are dropped even to listed addresses, until the socket closes;
  the program's next socket reaches them.
- **Blocking on mismatch.** When blocking on mismatch is turned on for a site, or its condition is
  changed, the connections already open to it are closed at the filter's next look at them, if by
  then the site's country is known and does not meet the condition. The filter looks at an open
  connection again not by time but as it sends data: one that sends little is looked at rarely,
  and one that only receives, such as a long download, when it sends again.
- **ICMP.** ICMP (ping) does not pass through content filters on macOS and is not filtered.
- **Network sign-in window.** The macOS window for signing in to a network (Captive Network
  Assistant) does not pass through content filters: the sign-in page, and wherever it leads, opens
  through the network the Mac is on. No other program's traffic goes through this window.
- **Virtual machines and internet sharing.** The filter covers only what runs on the Mac itself:
  virtual machines and internet sharing from the Mac are not filtered.
- **Root.** A program running as root can turn the filter off. The filter is not an antivirus.

## For developers

### Requirements

macOS 13 or later, Swift 5.10 or later.

### Modules

| Module | Contents |
|---|---|
| `LegalWallRules` | Pure logic, no system calls: the lists (`SiteList`), the decision (`Policy`), the settings (`FilterConfig`), reading the first bytes of a connection (TLS ClientHello, HTTP, proxy requests, DNS messages), Punycode, IP addresses and networks. |
| `LegalWallFilter` | The Network Extension content filter (`FilterProvider`) and what it asks of the system: routes and interfaces, the processes behind connections and their code signatures, the system rules that keep UDP traffic from leaving by a direct connection when the secure connection drops (`TunnelGuard`), the log of blocked connections, the control channel. |

### Embedding

A working program cannot be built from the core alone. It needs an app that installs the system
extension, sends the settings and shows what the filter reports.

The app's filter extension names a subclass of `FilterProvider` as its filter provider
(`NEProviderClasses` in its Info.plist) and configures the core once, before anything else runs:

```swift
import NetworkExtension
import LegalWallFilter

autoreleasepool {
    FilterEnvironment.configure(FilterEnvironment(
        logSubsystem: "com.example.filter",
        folder: URL(fileURLWithPath: "/Library/Application Support/com.example.filter"),
        ownServers: [],
        sandboxed: false,
        controllers: #"anchor apple generic and identifier "com.example.app" and certificate leaf[subject.OU] = "ABCDE12345""#))
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
```

The app sends its settings as a `FilterConfig`, encoded in JSON, over its own XPC interface. That
interface is served by `ControlServer`, which accepts only programs that meet the `controllers`
code signing requirement. The core holds no names, folders or servers of its own: all of them come
from `FilterEnvironment`.

### List format

A list is plain text. Entries are separated by line breaks, spaces, tabs, commas or semicolons.
`#` starts a comment that runs to the end of the line; so does `!` at the start of a line, unless
the line holds entries, the first of them an exception. Each entry may be written in any of the
forms that other lists and tools use:

| Entry | Covers |
|---|---|
| `example.com`, `.example.com`, `*.example.com`, `+.example.com`, `domain:example.com`, `full:example.com`, `\|\|example.com^`, a link | the name and all its subdomains |
| `пример.рф` | the same, in any script (read as Punycode) |
| `.ru`, `*.ru`, `.рф` | a zone: every site under a top-level domain |
| `!shop.example.com`, `!.ru` | an exception: the name and its subdomains, or the zone, are off the list although a wider entry is on it |
| `203.0.113.7`, `2001:db8::1` | one address |
| `203.0.113.0/24`, `2001:db8::/32` | a network no wider than /8 (IPv4) or /16 (IPv6); a wider one covers a large part of the internet and is ignored |

Of a site's name and the names above it, the nearest one on the list decides, so an exception may
have an entry of its own under it: with `.ru`, `!example.ru` and `news.example.ru`, every site in
the zone is listed but example.ru, and news.example.ru is listed. Of a name listed both as an entry
and as an exception, the first one counts; the user's own entries come before the subscriptions'.
An exception is a name or a zone, not an IP address.

### The order of decisions

The rules apply in this order:

1. **The local network** (the router, printers, AirDrop): always let through. The exception is a
   proxy server that macOS's network settings name, on the Mac itself or in the local network. It
   is a way out to the internet: it is closed to the programs in Always Blocked, and for any other
   program a request through it is judged by the site the request names.
2. **A program in Always Blocked**: closed, whatever the way. A program of the secure connection is
   never closed by this rule, since the secure connection itself would be closed with it.
3. **The secure connection's own traffic through the Mac's network**, that is, a connection made by
   a program able to set up secure connections: always let through, so that the secure connection
   can be restored after a drop. A connection made by any other program through the Mac's network
   is a direct connection, whatever the routes.
4. **An address in Always Blocked**: closed, whatever the way.
5. **The app's own servers** (`FilterEnvironment.ownServers`): always let through, for any program,
   unless the user turns this off (`FilterConfig.allowServer`, on by default).
6. **The list mode the user chose**, with these exceptions.
   - White List. Two kinds of connections to addresses off the list may still use a direct
     connection: the network's own sign-in (a captive portal), while macOS asks for it; and, where
     an add-on says so (`FilterAddOn.listedSite(at:)`), a connection to a site at an address that a
     listed site's lookups returned (a shared address). A route belongs to an address, and one
     address serves many sites, as on a content delivery network.

     Until either a program of the secure connection is allowed or a secure connection set up in
     macOS's own settings is seen, the White List closes nothing (`Policy.listWaits`). Otherwise
     the device would have no internet beyond the listed sites, and the program of the secure
     connection no way to reach its server. Always Blocked applies in the meantime all the same.
   - Black List. Addresses off the list are let through. When the list holds site names, the
     exception is what cannot be told apart from a listed site leaving by a direct connection: a
     QUIC connection whose site's name macOS did not report (the browser resolves names on its
     own) is dropped without its packets being read and without a record in the log, and the
     browser retries over TCP, where the site's name can be read; a connection with a hidden name
     at an address that none of macOS's lookups returned is blocked.

**Connections without a readable site name.** A connection whose site cannot be told from its
name, because it names none or hides it (ECH), is judged by the names under which macOS's lookups
returned its address. Under the White List it counts as listed only if every one of those names is
listed; under the Black List, if any one is.

**Name lookups.** Plain name lookups (port 53) are judged by the name they ask for, unless the user
lets all of them go out. Under the White List, only lookups to macOS's name servers or to the local
network are judged so; a lookup to a program's own name server is judged by the server's address,
since port 53 would otherwise be a way past the secure connection. Under the Black List, lookups to
any server are judged so, except to a server at a listed address: a lookup to it is judged by the
address.

**Routes.** Where a connection goes is asked of macOS itself: by its routes and by the interface
that the connection's source address belongs to. Any secure connection, and any routes its program
sets, are therefore judged as the system applies them, whatever the program and its protocol.
While the route check is on (`FilterConfig.checkRoutes`), a connection that the program of the
secure connection sends by a direct connection on behalf of another program, under routing rules of
its own, is judged as that program's own direct connection, shared addresses of the White List
included.

### Tests

```bash
swift test --parallel
```

## License

GPL-3.0-only. See [LICENSE](LICENSE).
