module github.com/ProjectClash/Clash-Core/parity/oracle

go 1.26.0

toolchain go1.26.12

// The reference: what this core has to agree with. Moving it is a pull request of its own, with the answers it changes.
require github.com/metacubex/mihomo v1.19.36

// As mihomo's own go.mod has it.
replace google.golang.org/protobuf => github.com/metacubex/protobuf-go v0.0.0-20260306035419-7ceee0674686
