# Bench

Runs this core and mihomo one after the other on this machine, with the same profile, and compares them. It needs Linux, Go
and a network address of IPv4, even if nobody else is in that network.

```sh
cargo run --release --manifest-path bench/Cargo.toml
```

It builds both: this core as it is here, and mihomo in the version that `parity/oracle/go.mod` names, whose sums are in the
`go.sum` beside it. mihomo is built with the flags of its usual release. With `--theirs FILE` an older build of this core
can stand in place of mihomo, which says whether a change made it slower, and with `--strict` the program ends with 3 if it
did. `--help` lists the rest.

## Reading it

- Every core is measured several times, in turns. A value is the middle of the runs, with the least and the most behind it.
- One of them is better or worse only if two that are the same would look like that in fewer than 1 of 100 cases. Else it
  says *the same*. That is asked of the order of the runs alone, so that more runs see a smaller difference. With fewer than
  five nobody can say. `--strict` asks for the same of all lines together, for which it needs six.
- What goes up is counted where it arrives.
- *No core* is the same load without any core. That is as much as the machine and the load allow: no core can have less time
  until the first byte, or more new connections. Data crosses the machine twice with a core and once without, so that half
  of the throughput is near the limit if all CPUs are busy.
- The load runs on the same CPUs. Throughput says what is left for a core beside it. *CPU* is what the core alone used, and
  is what counts for a battery.
- *Memory* is what belongs to the core alone and cannot be read from a file again. *With shared* adds the pages of its file.

Close everything else first: another program at work shows in the spread.
