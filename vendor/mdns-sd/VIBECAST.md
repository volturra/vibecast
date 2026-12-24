# mdns-sd 0.21.7, patched for vibecast

The published source of [mdns-sd](https://github.com/keepsimple1/mdns-sd) 0.21.7
(crate checksum `e6743ed743ff2bada2b8651ef298d3f98addb0b74844f19cdd57137d8bd0219e`),
used through `[patch.crates-io]` in the root `Cargo.toml`. Cargo applies that only in
this workspace: another one that uses `vibecast-discovery` needs the same entry, or it
gets the unpatched release.

## Why

mdns-sd limits nothing that other hosts can make it do. It reads its socket until
no packet is left before it runs commands and timers, and it caches every record.
Any host on the LAN could make a receiver undiscoverable with about 20 packets per
second, or grow its memory without end.

## What we changed

Every change is in `src/service_daemon.rs`, `src/dns_cache.rs` or
`src/service_info.rs`, and is marked `vibecast patch`.

- One pass of the run loop reads each socket for at most 20 ms.
- The cache holds at most 64 records for one name and type, 512 instances for one
  service type, and 4,096 records in total, where a TXT record counts once more for
  every 256 bytes. Records that lead to no service being
  browsed and no hostname being resolved are evicted first, then the services that
  were refreshed longest ago. An evicted browsed service is reported as removed and
  is found again when it next announces itself or answers a query. Registered
  services are not part of the cache.
- At most 16,384 timers, 256 delayed responses and 256 fast resolve retries. After
  dropping timers, the daemon wakes every second until the last dropped timer is due.
- Queries that lead to the same delayed answer share one.
- The daemon's metrics show the lengths of the last two queues as `delayed-responses`
  and `resolve-retries`, and the number of remembered services as `resolved`, for the
  tests.
- `ipv4-sockets` and `ipv6-sockets` are 0 when the daemon could not open that socket,
  which upstream only logs at debug level. `MdnsResponder::start` uses them when
  present, and warns and skips the check on an unpatched crate that omits both.
- A question repeated in one packet is answered once, and new addresses of one host
  in one packet lead to one pass over the cached services, not one each.
- Service types and names in a question match in any case, as RFC 6762 section 16 says.
- A service that is not probed is announced twice on an interface that appears later,
  as on the others.

A host that sends forged records can still push real services out of the cache for
as long as it keeps sending. mDNS has no authentication, so it could as well forge
their goodbye packets.

`Cargo.toml` lost its `readme` line and its example, test and dev-dependency sections. The upstream
`examples/`, `tests/`, `Cargo.toml.orig`, `README.md`, `CHANGELOG.md`, `Cargo.lock` and `.github/` are
left out because the build does not use them. The crate is not a workspace member, so
the unit tests inside `src/` do not run here; `vibecast-discovery` tests the changes
in `src/mdns/flood_tests.rs`. `cargo deny` checks advisories only for registry
crates, so watch upstream's for this one.

## How to update

1. Replace `src/`, `Cargo.toml` and the licence files with the new release's, and
   check its checksum.
2. Port the changes: search for `vibecast patch` in the old copy.
3. Remove the line and the sections named above from `Cargo.toml`, and set the version in the root
   `Cargo.toml` and in this file.
4. Run `cargo test -p vibecast-discovery --all-features`.

## When to drop it

Drop it when an upstream release has a limit for everything listed under "What we
changed". The values may differ from ours. To check:

1. Read the release's source for the limits, also of the queues and names behind our
   metrics. Those are not upstream, so delete the tests that read them, and find
   another way for `MdnsResponder::start` to see a missing socket.
2. Remove the `[patch.crates-io]` entry, put the release's values into the other tests
   in `flood_tests.rs`, which expect ours, and run them.
3. If they pass, delete this directory, the workspace `exclude`, the `vendor/**`
   filters in `.github/workflows/ci.yml` and in `docs/ci-cd.md`, and the mentions in
   `AGENTS.md`, `deny.toml`, `docs/ci-cd.md` and `flood_tests.rs`.
