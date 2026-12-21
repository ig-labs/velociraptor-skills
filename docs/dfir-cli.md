# Mixed-priority host collection

Use `--bundle ir-fast-live` for a live Windows triage request that submits
volatile state and lightweight execution checks first. Other named profiles,
including `--collection-type all`, automatically mark applicable first-pass
artifacts urgent. Deeper artifacts use normal priority within the same request.
Preview the resolved `urgent_artifacts` with `vraptor collect plan`.
See [targeted follow-ups](../skills/velociraptor-collection/references/collection-types.md#fast-live-follow-ups)
for the driver, library hijacking, and ZoneIdentifier artifacts outside this bundle.

Repeat `--urgent-artifact ARTIFACT` to mark selected artifacts in the same
host collection request as urgent. Each name must belong to the requested
artifact set. For live Windows first-pass triage, prioritize current network
connections, processes, and DNS cache, followed by Prefetch, BAM, and Amcache
for execution history. This example keeps SRUM at normal priority:

```sh
./vraptor collect analyze --id ir1234 --server-profile lab \
  --client-id C.0123456789abcdef \
  --artifact Windows.Network.NetstatEnriched \
  --artifact Windows.System.Pslist \
  --artifact Windows.System.DNSCache \
  --artifact Windows.Forensics.Prefetch \
  --artifact Windows.Forensics.Bam \
  --artifact Windows.Detection.Amcache \
  --artifact Windows.Forensics.SRUM \
  --urgent-artifact Windows.Network.NetstatEnriched \
  --urgent-artifact Windows.System.Pslist \
  --urgent-artifact Windows.System.DNSCache \
  --urgent-artifact Windows.Forensics.Prefetch \
  --urgent-artifact Windows.Forensics.Bam \
  --urgent-artifact Windows.Detection.Amcache
```

Vraptor submits missing urgent flows first. Velociraptor lets urgent flows
bypass the normal client concurrency limit, so select the subset needed for
the first pass on the target. Keep SRUM and broad timeline collection at normal
priority. A reused matching flow keeps its original
priority. Request status records `requested_urgent` and the server-reported
`flow_urgent` per artifact. Use the saved request ID to resume polling and
analysis of the same flows.
See [lightweight urgent candidates by evidence group](../skills/velociraptor-collection/references/collection-types.md#lightweight-urgent-candidates)
for identity, persistence, authentication, script execution, defense evasion
and other triage artifacts.
