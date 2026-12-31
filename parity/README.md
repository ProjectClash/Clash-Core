# Parity

This core has to do what the Go core does. Nobody judges that by reading: the same input goes to both, and the answers
have to be the same.

- `rules/cases/` holds the input: connections, and rules to try on each of them. All of it is made up.
- `rules/answers/` holds what the reference answers. No one writes these files by hand.
- `oracle/` asks the reference. Its `go.mod` says which version that is.

CI asks again on every change and fails when an answer here is not the reference's. The run then shows the
difference and offers the right files as the artifact `parity-answers`. With Go installed, `go run . -write` in
`oracle/` does the same.

An answer tells more than which target won: how a rule was read, the words it was refused with, and whether it asked for
the address of the host or the owner of the connection. Asking when the reference does not costs a DNS query, or leaks
one.

`crates/clash-core/tests/rule_parity.rs` holds the Rust code to the answers. It lists each rule that is known to come
out differently, with the reason; anything else that differs fails.

## Not compared yet

- `GEOIP` other than `LAN`, `GEOSITE`, `IP-ASN` and `RULE-SET`, which need data files.
- The rule types that [ProjectClash/Clash](https://github.com/ProjectClash/Clash) adds to mihomo:
  `SOURCE-APP-SIGNING-ID`, `SOURCE-APP-TEAM-ID`, `PROTOCOL`, `SUBNET` and `CELLULAR-RADIO`.
