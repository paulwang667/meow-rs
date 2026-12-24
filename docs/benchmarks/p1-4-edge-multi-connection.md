# P1-4 benchmark: single vs dual QUIC connections per edge

P1-1 lifted the edge↔gateway tunnel to 256 concurrent bidirectional streams
over one shared QUIC connection per edge. P1-4 is the candidate follow-up:
carry each edge's streams over more than one QUIC connection. This benchmark
measures the upper bound of that change before deciding whether to build it:
200 concurrent tunneled streams, each echoing 512 KiB (100 MiB one-way,
200 MiB bidirectional), with 1 vs 2 connections between the same edge and
gateway endpoints.

**Result:** two connections raise loopback throughput by 20–25% (101 → 122
MiB/s raw tunnel, 96 → 120 MiB/s production path) while CPU per byte rises
7–10% and peak RSS rises 12–16%. Neither configuration saturates the 8-core
host (~2.8 vs ~3.7 cores of whole-process CPU). On real residential uplinks
the per-edge bandwidth ceiling is far below this, so the gain is an upper
bound.

**Decision (2026-12-24): P1-4 is not planned.** The gain does not justify the
complexity or the extra memory, and the loopback numbers do not establish a
benefit on real residential uplinks. Re-open only if a real edge is observed
saturating its single connection while the uplink is not full and CPU has
headroom.

## Harness

Two examples under [`crates/meow-iroh/examples`](../../crates/meow-iroh/examples):

| Example | Path under test | 2-connection modelling |
|---|---|---|
| `p1_4_bench_raw.rs` (primary) | Wire framing + edge accept loop + loopback TCP echo, **without** the gateway registry | N connections from the **same** edge endpoint to the **same** gateway endpoint, each with its own accept loop |
| `p1_4_bench.rs` (reference) | Full production path: `gateway.dial` → edge `connect_and_serve_with_options`, `StreamAdmission`, `EdgeTimeouts`, ACL | Two edge endpoints (two edge ids, one connection each) because the registry still allows one connection per edge |

Common to both:

- Both endpoints are built with the shared `transport::transport_config` /
  `edge_transport_config` helpers (256 bidi streams, 32 MiB receive window).
  The gateway ACL permits IPv4 loopback only (the echo target).
- Each of the 200 streams runs the same wire OPEN/REPLY handshake (raw
  verifies it over `wire::`; production returns an `IrohStreamConn`), dials a
  loopback TCP echo server, writes its 512 KiB payload while concurrently
  reading the echo, and verifies the returned bytes. The timed region starts
  at a barrier just before stream setup and includes stream open / dial, OPEN
  and REPLY, and the transfer.
- Streams are split across connections by `stream_idx % connections` (even
  round-robin, no load-aware placement).
- Gateway, edge(s), echo server, and the load generator all run in one
  process on the same host over loopback. CPU and RSS come from
  `/usr/bin/time -l` for that whole process, so they compare the two
  configurations but are not per-role costs.

## Host and build

| Field | Value |
|---|---|
| Host | Apple M1, 8 cores, 16 GiB RAM |
| OS / kernel | macOS 27.2.1 (Darwin 27.2.0 arm64) |
| Toolchain | rustc 1.98.1 |
| Commit | `1e9640a6` (`cargo build --release`) |
| Runs | 3 per configuration, sequential, no other workloads started by us |

The host is shared; absolute numbers drift between sessions (see
[Reproducibility](#reproducibility)).

## Commands

```bash
cargo build --release -p meow-iroh --example p1_4_bench_raw --example p1_4_bench

for c in 1 2; do for r in 1 2 3; do
  /usr/bin/time -l ./target/release/examples/p1_4_bench_raw \
    --connections "$c" --streams 200 --stream-bytes 524288
done; done

for c in 1 2; do for r in 1 2 3; do
  /usr/bin/time -l ./target/release/examples/p1_4_bench \
    --connections "$c" --streams 200 --stream-bytes 524288
done; done
```

Each run prints one `bench[_raw] ... ok= elapsed_s= one_way_MiBps=
bidir_MiBps=` line. Issue count is checked in the examples: any failed
stream or hash mismatch exits non-zero.

## Results

`bidir` throughput is the 200 MiB bidirectional total divided by elapsed
time. CPU is `user + sys`; cores used is CPU seconds / elapsed seconds.
RSS is the process peak.

### Raw tunnel transport (primary)

| Conn | Run | Elapsed s | Bidir MiB/s | User s | Sys s | CPU s | RSS MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 2.170 | 92.2 | 1.68 | 4.31 | 5.99 | 173.0 |
| 1 | 2 | 1.757 | 113.8 | 1.39 | 3.26 | 4.65 | 190.4 |
| 1 | 3 | 2.004 | 99.8 | 1.63 | 4.22 | 5.85 | 165.4 |
| 2 | 1 | 1.597 | 125.2 | 1.74 | 4.34 | 6.08 | 207.5 |
| 2 | 2 | 1.720 | 116.3 | 1.81 | 4.34 | 6.15 | 209.4 |
| 2 | 3 | 1.617 | 123.7 | 1.67 | 4.22 | 5.89 | 196.5 |

| Config | Elapsed mean (range) | Bidir MiB/s | CPU mean | CPU s / 100 MiB one-way | Cores used | RSS mean |
|---|---:|---:|---:|---:|---:|---:|
| 1 connection | 1.977 s (1.757–2.170) | 101.2 | 5.50 s | 2.75 | 2.78 | 176.2 MiB |
| 2 connections | 1.645 s (1.597–1.720) | 121.6 | 6.04 s | 3.02 | 3.67 | 204.5 MiB |
| Delta | −16.8% | **+20.2%** | +9.9% | +9.9% | +0.89 | +16.0% |

### Production path (reference)

| Conn | Run | Elapsed s | Bidir MiB/s | User s | Sys s | CPU s | RSS MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1.976 | 101.2 | 1.55 | 3.64 | 5.19 | 183.2 |
| 1 | 2 | 2.209 | 90.6 | 1.82 | 4.61 | 6.43 | 164.5 |
| 1 | 3 | 2.094 | 95.5 | 1.73 | 4.45 | 6.18 | 162.0 |
| 2 | 1 | 1.526 | 131.1 | 1.70 | 4.28 | 5.98 | 199.8 |
| 2 | 2 | 1.782 | 112.2 | 1.85 | 4.67 | 6.52 | 185.0 |
| 2 | 3 | 1.704 | 117.4 | 1.85 | 4.64 | 6.49 | 187.6 |

| Config | Elapsed mean (range) | Bidir MiB/s | CPU mean | CPU s / 100 MiB one-way | Cores used | RSS mean |
|---|---:|---:|---:|---:|---:|---:|
| 1 connection | 2.093 s (1.976–2.209) | 95.6 | 5.93 s | 2.97 | 2.83 | 169.9 MiB |
| 2 connections | 1.671 s (1.526–1.782) | 119.7 | 6.33 s | 3.17 | 3.79 | 190.8 MiB |
| Delta | −20.2% | **+25.3%** | +6.7% | +6.7% | +0.96 | +12.3% |

### Reproducibility

An earlier 3-run session on the same host and commit (means only recorded)
gave the same picture, with faster absolute times:

| Path | 1 conn | 2 conns | Throughput delta | CPU delta | RSS delta |
|---|---|---|---:|---:|---:|
| Raw | 1.845 s / 108.4 MiB/s / 5.35 s CPU / ~172 MiB | 1.526 s / 132.1 MiB/s / 5.53 s CPU / ~204 MiB | +21.9% | +3.4% | ~+19% |
| Production | 2.085 s / 96.3 MiB/s / 5.81 s CPU | 1.673 s / 120.2 MiB/s / 6.12 s CPU | +24.8% | +5.3% | — |

Individual runs vary by up to ~20% in elapsed time on this shared host, and
per-config CPU/byte varied from +3% to +10% between sessions. The throughput
delta was stable at +20–25% in both. For future re-measurement, prefer
interleaving the two configurations (or comparing medians of more rounds)
rather than trusting a single pair.

## Interpretation

- **Why two connections help:** each stream costs a TLS/QUIC record
  encrypt+decrypt and loopback copies on both endpoints. One connection
  serializes much of that per-connection state, and the in-flight datagram
  budget per connection limits how much work overlaps. Spreading streams
  across two connections roughly doubles the connection-level concurrency,
  cutting wall time 17–20% while total CPU grows only 3–10%.
- **CPU per byte gets slightly worse** (+7–10%): two connections duplicate
  per-connection work (ACKs, flow-control, loss detection, UDP socket
  processing) and the gains come from parallelism, not efficiency.
- **CPU is not saturated:** the process used ~2.8 cores (1 conn) vs ~3.7
  cores (2 conns) out of 8, and that includes the echo server and load
  generator in the same process. This is a loopback test; it says nothing
  about edge uplinks, where the residential WAN link (often tens of Mbps and
  tens of ms RTT) is the real ceiling. At typical edge uplink rates, 200
  concurrent 512 KiB streams are very unlikely, and a single connection's
  256-stream / 32 MiB window is not the bottleneck.
- **Memory cost:** a second connection adds ~28–35 MiB peak RSS in this
  harness (+12–16%), which matters on the smallest edge devices (OpenWrt /
  low-RAM hosts) but is minor on desktops.
- **Implementation cost for a real P1-4:** the edge registry, admission and
  active-stream accounting, BUSY failover, sticky bindings, reconnection and
  observability are all currently keyed per edge with one connection. A
  multi-connection design must extend all of them (per-connection lifecycle,
  shared or per-connection admission caps, stream placement policy and
  counters) and define what happens when only one of N connections dies.
  The benchmark also only exercises even round-robin placement (no
  load-aware distribution), so real gains depend on the placement policy.
- **Decision:** **not planned (2026-12-24).** The loopback gain (+20–25%) is
  real but conditional, and comes with ~3–7 points of extra CPU per byte and
  ~28–35 MiB extra peak RSS. Residential uplinks make the single connection's
  capacity far from the bottleneck for typical edge traffic, so the expected
  production benefit is small or nil while the implementation touches the
  registry, admission, BUSY failover, sticky bindings, reconnect and
  observability. Left in the tree as a documented decision: if a real edge is
  later observed hitting a single-connection limit (e.g. sustained high active
  stream counts with CPU headroom and spare uplink), revisit this benchmark
  first and implement only as opt-in (`connections` default 1).
