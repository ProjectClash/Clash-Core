# Bench

Runs this core and mihomo one after the other on this machine, with the same profile, and compares them. It needs Linux, Go
and an address of IPv4 with a way to other networks, even if nobody is there.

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
  five nobody can say. `--strict` asks it of all lines together, and may be wrong in 5 of 100 cases. It needs six runs.
- What goes up is counted where it arrives.
- *Bare copy* and *bare splice* are relays with nothing in them but the calls of the system that a relay needs. That is
  what this machine can do, and what a core can come to: what they need is there before a connection comes. *Copy* goes
  through the program, as it has to on every system but Linux, and wherever something is encrypted. *Splice* leaves the
  bytes in the system, through a pipe.
- *No relay* is the same load without anything in between: how fast the load itself is.
- The load runs on the same CPUs. Throughput says what is left for a core beside it. *CPU* is what the core alone used, and
  is what counts for a battery.
- What the rules cost is the difference of two other lines. A few µs are noise there, and may be below zero.
- *Memory* is what belongs to the core alone and cannot be read from a file again. *With shared* adds the pages of its file.

Close everything else first: another program at work shows in the spread.
