# All-source proxy probes on GitHub Actions

Public execution repository. This tree is world-readable by design: subscription data and API tokens must never appear here — every credential lives in Actions secrets, and Git history is treated as public.

## Pipeline

1. Read original subscriptions from Sub-Store (`GET` only). Exclude generated `probe-*`, `chain-*`, `rust-*`, `测活-DMIT`, and `官方可用` sources to avoid feedback loops.
2. Use native mihomo with a pure IPv4 runtime on the GitHub-hosted Ubuntu runner. Validate each node with its full dialer dependency closure; never strip a required dialer into a direct connection.
3. Request `https://www.cloudflare.com/cdn-cgi/trace` through a node-specific loopback HTTP listener, with certificate validation and no direct fallback. Only a successful trace with a global `ip` and valid `loc` counts as alive. Every node gets a short first pass (a 1KB trace that needs longer is unusable); only failures spend the full timeout in a second pass, so a dead node costs fast+full instead of full+full. Curl requests the trace domain with `--ipv4`; the response supplies the measured exit IP. An IPv6 entry literal is used only after an explicit mapping to its known IPv4 entry.
4. Rename from source/country/protocol/exit hash/connection fingerprint. Timing is not embedded in names.
5. For **GlaDOS only**, group successful nodes by actual trace exit IP. For a duplicate-exit group prefer Shadowsocks (`ss`); if the group has no SS, keep one deterministic member. A unique exit is retained regardless of protocol (including AnyTLS/Trojan). This is NOT a global SS-only filter. Other sources keep their protocols and are not collapsed by exit.
6. PATCH fixed files in the existing secret Gist. Retain unrelated Gist files. Same YAML content produces no new revision. GitHub Gist PATCH rejects `If-Match` (HTTP 400); instead serialize this workflow and recheck the managed-file snapshot before writing. This is not server-side atomic compare-and-swap: never add a second writer for these managed filenames.

## Failure policy (node-level, with a grace round)

A source is **not** frozen as a whole when it fails. Each round records how many
of its nodes were actually dialled (`measured`), how many were unusable
configuration (`invalid`) and how many could not be judged because an IPv6
entry has no explicit IPv4 mapping (`unverifiable`). A node counts as dead **only** when this
round dialled it and the attempt failed.

| Round result | Artifact |
|---|---|
| any alive, at least half of the previous count | replaced with this round's alive set |
| any alive, fewer than half (severely reduced) | kept this round; replaced by the alive set on the **2nd consecutive** reduced round |
| any alive, but some nodes could not be judged (`unverifiable`, or the front was not proven alive) | **held** (`unproven_hold`): a shrink is published only when every missing node was dialled and failed |
| every dialled node failed | kept this round; **dropped** on the **2nd consecutive** round, so its dead nodes leave the merged subscription |
| source could not be fetched | kept (nothing was proven) |
| **no node could be dialled** (every root rejected by kernel validation) | kept (`not_dialled`); `unproven_rounds` advances, `bad_streak` does not |
| nodes hang off a dead or unmeasured front (`uses_front`) | kept (`front_unproven`); the front is measured once per round so this is attributable |
| IPv6 entry or front has no explicit IPv4 mapping | kept (unverifiable, never scored dead) |
| a retained artifact is unparsable (`proxies: null`, truncated) | quarantined and deleted on the same PATCH instead of blocking the round |

`bad_streak` in `manifest.json` is the consecutive-round counter that drives the
grace and counts **proven** failures only. `unproven_rounds` counts consecutive
rounds that produced no node-level evidence at all (unfetchable source,
unmeasurable nodes, unprovable front); it never deletes an artifact and exists
so an unjudgeable source is visible instead of silently frozen. Only the
survival baseline and those counters force a manifest-only revision;
audit-only fields are allowed to lag so a failed round does not create revision
noise.

A held source keeps its previous body until the missing nodes can be judged
again. That is deliberately conservative: a source with an unmeasurable member
will not shrink while the pure IPv4 runtime cannot judge it, because the
alternative is deleting a node for a limitation of the observer.


## Naming

A published name is `<flag><country>-<brand>-<city>` plus, only when two
connections would otherwise share it, an ordinal `-2`/`-3`. The ordinal is
chosen **once**: the resulting name is stored in `manifest.json` under `names`,
keyed by connection fingerprint, with one namespace per published file (the
merged subscription and each `source-*.yaml`). Later rounds reuse it verbatim,
so a node keeps its name when a sibling dies, when a geolocation lookup is
temporarily unavailable, or when another source is added.

The table is bounded: entries are dropped only once it outgrows the live set by
2x (or 1000 connections). Connections that are no longer published lose their
reservation and would receive a new name if they returned.

`manifest.json` also carries `http1` per source: alive nodes that negotiated
HTTP/1.1 instead of HTTP/2. It is an audit signal for a downgraded hop, never a
deletion rule.

Three audit fields are recorded per source and never affect selection:
`delay_median_ms`/`delay_p90_ms` (end-to-end round trip from curl's
`%{time_total}`, or from the optional kernel `/delay` prefilter when enabled;
0 = no evidence), `landing` (`same`/`transit`/`unknown`, comparing the measured
exit with the node's `server` literal — a relay or CDN front is legitimate, so
it is annotated only), and `asn_class` (`cdn`/`datacenter`/`residential`/
`mobile`/`unknown`, from the egress ASN).

The `/delay` prefilter is **opt-in** (`PROBE_DELAY_PREFILTER=1`). Measured on
the real workload, a safe configuration (a failed 3s probe retried at curl's
full 15s budget) cost more wall time than it saved once kernels were merged:
121.4s vs 81.7s of measurement, with no additional alive nodes.

Measurement reuses identical complete connection definitions within one
kernel batch, including aliases in different sources. The resolved dialer/group
closure participates in the fingerprint, so different chains never share a dial.
Success, invalid, unverifiable and prefilter results are mapped back to every
source label. This evidence is discarded after the call: every new round still
dials all distinct connections. Independent sources share a kernel; a failed
shared kernel retains the existing per-source recovery path.

Each bounded thread now runs a short trace and, on failure, its full-budget
retry immediately. This removes the all-lanes first-pass barrier while keeping
the same budgets and never retrying a DIRECT leak. Curl's connection timeout
matches each attempt's budget because it includes the target TLS handshake;
a full retry is not capped at four seconds. Immutable graph closure and
dial-server snapshots avoid repeated dependency walks; returned collections are
copies. Geolocation prefetch batches all measured source exits before formatting.
Its completed metadata cache coalesces concurrent requests for the same exit;
independent Cymru and ip-api lookups run in parallel. IPWHO inputs are selected
before threads start, keeping each batch within its configured request budget.
Metadata remains memory-only and is never reused as proof of proxy health.

Actions caches hold only the pinned, SHA-256-verified mihomo archive, public
monthly ASN archives, and pip downloads. Restored archives are validated before
use. Subscriptions, measurements, credentials and exit-IP metadata never enter
Actions caches. A missing monthly ASN dump may use the previous month, while the
next run still retries the current month.

Run the deterministic offline comparison with `python tools/benchmark_probe.py`.
It reports three-sample medians with simulated fixed network delays; these are
regression/performance evidence, not a claim about live subscription wall time.

Before measuring, the probe records the runner's own IPv4 egress address
with a proxy-free `curl --ipv4` trace. If a verified IPv4 baseline cannot be
obtained, the round stops with `runner_baseline_failure` before dialing nodes.
A node that reports that address is counted in `direct_leak` and never counts
as a measured alive node. Kernel startup waits for both the controller and all
node listener sockets within one shared 15-second deadline, preventing a
listener startup race from being scored as node failure.


## Trigger / cadence

Actions → **All subscription probes** → Run workflow. The optional `sources_json` input accepts a JSON list (for example `["ikunkun","pokenmen","健康中心","prologue","233pio","saki","glados"]`); duplicates are removed. An empty input keeps the full-source schedule. Scheduled every six hours at minute 23 (UTC), with one run at a time. GitHub scheduled execution is best effort and may be delayed.

**The runtime is pure IPv4.** Trace requests use `curl --ipv4` against the
trace domain, mihomo runs with `ipv6: false`, and exported proxies carry
`ip-version: ipv4`. Host IPv6 capability and legacy overrides cannot enable
IPv6. No IPv6 helper, helper SSH session or helper credential is used.

An IPv6 entry literal (including a required front) can be replaced only by
an explicitly known IPv4 entry: the optional private `PROBE_IPV4_MAP_JSON`
mapping or supported mapping metadata in existing Sub-Store Script Operators.
The replacement preserves the original port, protocol, SNI and other TLS or
transport settings. Mapping does not prove availability or authorize an
arbitrary alternative address. Unmapped IPv6 entries remain `unverifiable`,
are never dialled, and never count as dead. Ambiguous operator map entries are
excluded, and the sanitized round summary reports their `mapping_conflicts`
count. Conflicting explicit JSON mappings fail validation before network use.

After mapping, the proxy must still carry a successful HTTPS trace request
to the domain. The response's public exit IP is the measurement evidence;
the mapped entry address is never substituted for the exit. Runner location
and reachability can still differ from other networks.

## Secrets

- `SUBSTORE_BASE`: complete Sub-Store backend base URL, stored only as an Actions Secret.
- `PROBE_IPV4_MAP_JSON`: optional private JSON mapping of known IPv6 entries to IPv4 entries; omit when no supplemental mapping is needed. Never print its contents.
- `GIST_TOKEN`: dedicated token with Gist access, stored only as an Actions Secret.
- `GIST_ID`: the target Gist id, stored only as an Actions Secret. Treat it as sensitive — it is the only thing standing between the subscription and the world.

Gist `public: false` means **unlisted**, not access-controlled/private: holders of the raw URL can read the credentials in a subscription. The source code repository itself is public, so the Gist id must never be rendered into step summaries, logs, or committed files. Do not distribute raw URLs publicly.

## Adding a subscription source

Sources are discovered live from Sub-Store (`GET /api/subs`): a new Sub-Store sub is picked up by the next round with **no code or workflow change** — avoid the reserved `probe-`/`chain-`/`rust-` name prefixes (and `测活-DMIT`, `官方可用`).

A source that needs its own credential (auth header, token query parameter, or a URL hosted outside this Sub-Store) uses the reserved `SOURCE_SECRETS_JSON` Actions Secret: one JSON map keyed by exact source name, applied per source at fetch time. Adding the Nth source means updating that Secret's value only — never this repo. Full guide (bilingual): [docs/ADDING_SOURCES.md](docs/ADDING_SOURCES.md).

## Outputs

- `mihomo-alive.yaml`: fixed merged subscription (no per-run names).
- `source-<sha256(source-name)>.yaml`: one stable file per source.
- `manifest.json`: source names and counts, digest, and previous-result preservation flags.

Current-round node/exit records are written privately to
`PROBE_OUTPUT_DIR/exit-ips.json` with mode `0600`. They contain the exit reported
by curl, never a substituted entry address. This file is not published or cached.

No subscription/config files are uploaded as Actions artifacts or caches. Temporary runner storage is destroyed at job teardown. Logs contain aggregate counts only.

A run can publish healthy sources and still finish nonzero if other sources failed; consult the count summary and manifest preservation flags. Failed is not evidence that those nodes are globally dead. Previous good sources stay in the merged subscription until replaced by a successful candidate or deliberately removed.

## Local tests

```sh
python -m pip install PyYAML==6.0.3
python -m unittest discover -s tests -v
```

## Old executors

Only retire confirmed probe measurement/writer services after the first full-source run is reviewed. Keep Sub-Store, its upstream source subscriptions, its backup timer, unrelated proxy services, and infrastructure health monitoring intact. Never delete local subscriptions just because `source: local`: many local subscriptions are original hand-authored node lists.
