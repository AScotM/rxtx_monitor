# rxtx-monitor v2.2.0

Dependency-free Linux network interface telemetry in JavaScript. Node.js 22 recommended. GPL-3.0-or-later.

## Usage

```sh
node main.js --list
node main.js --list --json
node main.js lo 10
node main.js --all --dashboard
node main.js eth0 --dashboard
node main.js eth0 60 --extended
node main.js lo 10 --csv
node main.js lo 10 --ndjson
node main.js lo --snapshot baseline.json
node main.js lo --diff baseline.json
node main.js --self-test
node main.js --help
```

Replace eth0 with a visible interface name. Duration is in seconds; interval and cooldown are milliseconds. Zero duration runs until interrupted. Traffic thresholds are MiB/s; errors and drops are counts per second. Dashboard requires a TTY; Ctrl+C stops it. CSV streams sample rows; JSON emits final summary; NDJSON streams events. BigInt counters are decimal strings in JSON. Snapshots are created exclusively (existing files are not overwritten), and comparison requires matching boot ID, network namespace and interface index.

## Design and limitations

Read-only sysfs collection with monotonic scheduling, time-weighted averages, per-interface recovery and explicit counter reset events. The max-failures option now reports a failure threshold instead of stopping the entire session. Interface discovery is at startup; newly named interfaces are not automatically added. Interface index reuse cannot always be detected. Separate sysfs reads are not atomic; no /proc/net/dev backend is implemented. Link utilization is an estimate based on reported speed and may be misleading for virtual links. Dashboard supports Ctrl+C, not interactive pause/resume or sparklines. Snapshot comparison reports counter deltas, not rates. Snapshot input should be trusted local JSON. Live interface recreation, failure recovery and lifecycle races have not been comprehensively tested. 

## License

GPL-3.0-or-later; see LICENSE.
