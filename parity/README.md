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
- `age/` holds files encrypted with [age](https://age-encryption.org/v1), whole and broken ones, and the keys to open them.
  The keys are made up and parted, as links are.
- `downloads/` holds profiles whose geodata is missing or broken. The oracle runs a small web server and reads each in a
  process of its own. The answers tell what the server was asked for and which files are there in the end.
- `traffic/` holds scripts: what a client sends, and in which order. Each is played against both cores at work, with the same
  servers of echo, web pages, packets and DNS behind them. The answers tell what the client read, whether the connection
  then ended or waited, and what the servers were asked, by which way and how often. Ports differ each time, so `$MIXED`, `$web` and others stand for
  addresses; `$web:` for the six bytes of one.
- `traffic/cases/api.json` is played in the same way, with requests to the API between those of clients. What changes from
  one run to the next, such as times, ids and the memory in use, is put as `<some>` or left out on both sides.
- `traffic/cases/proxies.json` sends clients through proxies: which server is asked for what, by which name or address, with
  which lookups, and what groups and the API make of a server that is not there. The server of these scripts speaks
  Shadowsocks without encryption.
- `shadowsocks/` holds what client and server of the reference say with each cipher, byte by byte, with random numbers and a
  clock that are given.
- `proxies/` lists servers of the reference and how a proxy of this core speaks to them. `go test` in `oracle/` opens them,
  and sends clients through the whole of this core to each. Nothing is recorded.
- `records/` holds DNS records of many kinds as bytes. The answers are how the API writes them.
- `oracle/` asks the reference. Its `go.mod` says which version that is.

CI asks again on every change and fails when an answer here is not the reference's. The run then shows the
difference and offers the right files as the artifact `parity-answers`. With Go installed, `go run . -write` in
`oracle/` does the same.

An answer tells more than which target won: how a rule was read, the words it was refused with, and whether it asked for
the address of the host or the owner of the connection. Asking when the reference does not costs a DNS query, or leaks
one.

An error of this core starts with its name, `Clash Core: `. What follows is compared word for word.

`rule_parity.rs`, `config_parity.rs` and `traffic.rs` in `crates/clash-core/tests/`, and `crates/clash-core/src/config/tests.rs`, hold
the Rust code to the answers. What the tests of rules and profiles know to come out differently is listed there, with the
reason; anything else that differs fails. A profile that makes the reference crash has to be refused here, in words of our own.

Not taken over is that mihomo garbles a `%` in some of its errors: `parsing "5%"` becomes `parsing "5%!"(NOVERB)`.

A data file that is missing or broken is fetched, and once more if what came is broken too. After that the reference
takes even a broken database, and exits when the first connection asks it; this core refuses the profile. It also leaves
no half of a file behind, and finds a file again whose name was not written as usual.

Where a client asks a server whether it wants the body of a request, with `Expect: 100-continue`, the reference keeps the
answer to itself, and a client that waits for it waits for ever. Here the client gets it, and after a second without one
it is told to go on. A plain request for an `https:` address, without `CONNECT`, is refused: the client would never see
whose certificate the server has. `lan-allowed-ips` and `lan-disallowed-ips` count for packets here as well.

Three things of `override-expr` are not taken over either. An assignment such as `.servers[] = .` gives every place the
value from before it, not what has become of it halfway through. An operator without a value, as in
`. | .name += select(false)`, is an error, never a value that is none. And one statement may only do so much work, as one
pattern may only take so much memory.

The API differs in this:

- `/upgrade` answers with an error, as this core does not replace its own files, and `/debug` is not there. Both leave the
  rest of the API as it is.
- `/connections` always tells the memory in use, also in its first answer.
- `null` as the body of `PATCH /configs` changes nothing. It makes the reference crash.
- With TLS it speaks HTTP/1.1 alone, and needs a certificate of the profile; the reference makes one up if there is none.
  With `ech-key`, or with `require-any` as `client-auth-type`, the port for TLS is not opened, as neither is supported
  yet, and the log says so.
- A folder of `external-ui` without `index.html` is not listed.
- Rare kinds of DNS records are written as bytes, as RFC 3597 has it.

Shadowsocks differs in this:

- An unknown `plugin` is refused; the reference leaves it out and connects without it.
- A stream cipher whose keystream is used up ends the connection. The reference starts the keystream again, which gives
  away what is encrypted.
- Padding is zeros, and not what the buffers held before.
- A connection that ends right behind the length of a chunk is an error, not a usual end.

## Not compared yet

- What a protocol itself refuses. That comes with each protocol.
- DNS over IPv6 and made-up addresses of IPv6: the reference goes by whether the machine it runs on has such an address.
- Timing: how long a dead server is tried, and how the bytes of one answer are cut into pieces.
- The text of the log.
- Which member `load-balance` gives to whom by its strategies, beyond that it stays the same: the unit tests hold what the
  source of the reference says.

[ProjectClash/Clash](https://github.com/ProjectClash/Clash) adds five rule types to mihomo: `SOURCE-APP-SIGNING-ID`,
`SOURCE-APP-TEAM-ID`, `PROTOCOL`, `SUBNET` and `CELLULAR-RADIO`. mihomo v1.19.36 refuses them, and so does this core
until it learns them.
