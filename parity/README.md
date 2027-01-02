# Parity

This core is compatible with mihomo. Nobody judges that by reading: the same input goes to both, and the answers have to
be the same.

- `rules/cases/` holds the input: connections, and rules to try on each of them. All of it is made up.
- `rules/answers/` holds what the reference answers. No one writes these files by hand. Where the cases need geodata
  or a binary rule set, the oracle builds the file from a few made-up entries and puts it here too, in base64.
- `profiles/` holds profiles in the same way: whole ones, and many with something odd or broken in them. The answers
  are the fields that differ from those of an empty profile, or the error.
- `configs/` goes one step further: from each profile, everything it names is made, and the answers tell what came out.
  Filters are tried on a list of names and addresses. Go picks which of several errors comes first by chance at times;
  then all of them are listed, and one has to match.
- `options/` holds proxies and listeners of every type, to compare each of their fields. Nothing is made of them.
- `links/` holds subscriptions: share links of every kind, and the files of proxy providers with their `override`. Links are
  parted at `://`, as the leak gate lets no link into this repository, not even one that is made up.
- `expressions/` holds what `override-expr` can say. Each is tried on the same proxy, and the answers tell which fields
  changed. Its `patterns.json` is about regular expressions, which geodata uses as well.
- `sites/` holds targets of connections. The answers tell what `load-balance` takes each for: those that are the same get the
  same member. That goes by the public suffix list, here that of the same day as in the oracle. A mihomo that others built may
  have an older one.
- `age/` holds files encrypted with [age](https://age-encryption.org/v1), whole and broken ones, and the keys to open them.
  The keys are made up and parted, as links are.
- `downloads/` holds profiles whose geodata is missing or broken. The oracle runs a small web server and reads each in a
  process of its own. The answers tell what the server was asked for and which files are there in the end.
- `traffic/` holds scripts: what a client sends, and in which order. Each is played against both cores at work, with the same
  servers of echo, web pages, packets and DNS behind them. The answers tell what the client read, whether the connection
  then ended or waited, and what the servers were asked, by which way and how often. Ports differ each time, so `$MIXED`, `$web` and others stand for
  addresses; `$web:` for the six bytes of one.
- `traffic/cases/proxies.json` is played in the same way, and sends clients through proxies: which server is asked for what, by
  which name or address, and with which lookups. Its answers also tell what the core has on its list at the end, and why it
  did not get to a target. The server of these scripts speaks VLESS with nothing around it.
- `proxies/` has a file for each protocol: servers of the reference, how a proxy of this core speaks to each, and what each
  must not take; and options that are refused when a profile is read, with the words for it. `go test .` in `oracle/` opens
  the servers, and sends clients through the whole of this core to all of them: straight, by way of another one of them, and
  through each kind of group. Nothing is recorded, as it is enough that they understand each other.
- `oracle/` asks the reference. Its `go.mod` says which version that is.

CI asks again on every change and fails when an answer here is not the reference's. The run then shows the
difference and offers the right files as the artifact `parity-answers`. With Go installed, `go run . -write` in
`oracle/` does the same.

An answer tells more than which target won: how a rule was read, the words it was refused with, and whether it asked for
the address of the host or the owner of the connection. Asking when the reference does not costs a DNS query, or leaks
one.

An error of this core starts with its name, `Clash Core: `. What follows is compared word for word.

`rule_parity.rs`, `config_parity.rs`, `traffic.rs` and `proxies.rs` in `crates/clash-core/tests/`, and `crates/clash-core/src/config/tests.rs`, hold
the Rust code to the answers. What the tests of rules and profiles know to come out differently is listed there, with the
reason; anything else that differs fails. A profile that makes the reference crash has to be refused here, in words of our own.

Not taken over is that mihomo garbles a `%` in some of its errors: `parsing "5%"` becomes `parsing "5%!"(NOVERB)`.

A data file that is missing or broken is fetched, and once more if what came is broken too. After that the reference
takes even a broken database, and exits when the first connection asks it; this core refuses the profile. It also leaves
no half of a file behind, and finds a file again whose name was not written as usual.

A file with nothing in it is no profile, as for the reference. Where standard input is empty, or what `-config` stands for,
the reference turns to a `config.yaml` in the folder it was started in, which nobody asked for; this core refuses that, too.

Where a client asks a server whether it wants the body of a request, with `Expect: 100-continue`, the reference keeps
the answer to itself, and a client that waits for it waits for ever. Here the client gets it, and after a second without
one it is told to go on. If the core itself refuses such a request, as it does without a login, it also ends the
connection: the body may still come, and nobody could tell it from the next request, for which the reference takes it. A
plain request for an `https:` address, without `CONNECT`, is refused: the client would never see whose certificate the
server has. The same goes for an upgrade to `wss:`. A port in `Host` that is no number is refused: the reference takes
it for a part of the name and goes to port 80. A request that does not say what program it comes from is not given the
name of a library, as the reference does. `lan-allowed-ips` and `lan-disallowed-ips` count for packets here as well.

This core cannot speak to every proxy yet, and does not read the files of providers. The reference does both. So that nothing
goes another way for that, one rule decides for all groups: **a group only uses a member that it would use whatever is in such
a file, and whether or not such a proxy works.** If that cannot be told, it refuses, and the error names what is lacked.

- `select` uses the member that is picked, or the first one if none is, as long as the profile itself has it. If the pick is
  not there and a file was not read, it refuses, as the pick may be in the file. A name that the profile has itself means that
  proxy, also if the file may have another one of that name.
- `fallback` uses the first member that works, as long as it knows of all before it whether they do.
- `url-test` and `load-balance` have to know all members, as each of them counts.
- A group within a group counts as what it leads to now. If its last test came to something that is lacked, that test says
  nothing either, and the group is tested again once it leads elsewhere.

The same holds for an option of a proxy that is not there yet, such as `flow`, and for what its `dialer-proxy` leads to. Each
protocol, each transport and TLS are asked about their options when the profile is read, so that none of them refuses anything
later that the profile already said. Where only a connection shows it, a group stops there as well, from the first test that
comes to it:

- The name of a server could be known to a server of DNS that cannot be asked yet, and none of the others that are asked for it
  has an answer, whether they fail or keep quiet. One that answers is believed.
- A server shows a certificate that TLS here does not take and that of the reference does. `proxies/tls.rs` lists them.
- A server refuses the greeting of this core and takes that of the reference, as one does that knows nothing newer than AES with
  CBC. It does not say so, so that the other greeting is sent over a second connection to see it.

What the reference cannot do either, such as a fingerprint that is none, makes a proxy that does not work, and groups go on
without it. So they do if a server is down, or the servers of DNS that the profile has for its name are.

Nothing ever goes around a proxy. Whatever goes wrong on the way to its server ends the connection, and so it does in the
reference. In this it differs:

- A `dialer-proxy` may name a group that leads back to the proxy. That is refused; the reference goes round until it crashes.
- The name of a server that has no address is asked for once for each connection, whatever the protocol. The reference does so
  with Trojan, and asks up to ten times with VLESS and VMess.
- If `dialer-proxy` leads to `REJECT`, a connection with VLESS begins and ends at once. The reference tries that ten times.
- If proxies follow each other by `dialer-proxy`, one that has the same server and port as the next is not named twice when that
  one fails.
- What comes about through VLESS does not end the count of failures of a group, as it does not with the other protocols.

The proxies that the `payload` of a provider of type `http` or `file` has, and `empty-fallback`, only stand in until the file is
there. The reference uses them for that time. Here they would be used for ever, so they are no members while the file was not
read. Packets that are refused end there and are not left to the next rule.

Three things of `override-expr` are not taken over either. An assignment such as `.servers[] = .` gives every place the
value from before it, not what has become of it halfway through. An operator without a value, as in
`. | .name += select(false)`, is an error, never a value that is none. And one statement may only do so much work, as one
pattern may only take so much memory.

## Not compared yet

- What the protocols refuse that are not spoken yet, such as a cipher that is none. That comes with each protocol.
- DNS over IPv6 and made-up addresses of IPv6: the reference goes by whether the machine it runs on has such an address.
- Timing: how long a dead server is tried, and how the bytes of one answer are cut into pieces.
- The text of the log.
- How long a test may take. Here only `timeout` says so. The reference also gives up a greeting over TLS after 10 seconds and a
  page after 30, if `timeout` is longer.
- Which member `load-balance` gives to whom where it goes by a hash, as the reference picks another key each time it starts.
- When members are tested again: after `interval`, and after failures. `groups.rs` in `crates/clash-core/tests/` and
  `stations.rs` in `crates/clash-core/src/` hold that.
- What is fetched while the core runs: the files of providers, and newer data files.
- Rule sets of type `file` and `http` in a profile at work. This core does not read their files yet, and the log says so. What
  `rules/` compares is the sets themselves.

[ProjectClash/Clash](https://github.com/ProjectClash/Clash) adds five rule types to mihomo: `SOURCE-APP-SIGNING-ID`,
`SOURCE-APP-TEAM-ID`, `PROTOCOL`, `SUBNET` and `CELLULAR-RADIO`. mihomo v1.19.36 refuses them, and so does this core
until it learns them.
