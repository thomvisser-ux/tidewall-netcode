## What and why

## How it was tested
<!-- New or updated tests; for network behaviour, the seed and link conditions. -->

## Checklist
- [ ] `sh tools/check.sh` passes
- [ ] Tests with the change; a bug has a failing regression test first
- [ ] Touches untrusted input? Every length and count capped, a property test that only the typed error escapes, and a fuzz case
- [ ] New dependency? Its `docs/DEPENDENCIES.md` row is in this PR (after the WP0 freeze, with a CONTRACTS.md erratum)
- [ ] Changes `docs/PROTOCOL.md`, `docs/m1/CONTRACTS.md` or `docs/m1/c6-scenarios.json`? Before the WP0 freeze, an edit; after it, an erratum recorded at the end of the file with its reason. `protocolId` bumps only after the M1 freeze tag
- [ ] Changes `docs/m2/CONTRACTS.md`? Before the M2 contracts freeze (`m2-contracts-freeze`), an edit; after it, an erratum `M2-E…` recorded at the end of the file with its reason
- [ ] Touches a lockstep simulation? PROTOCOL §Determinism specification respected

## Review record (security-class only; SPEC §6, M1 exit 10, M2 exit X5a)
<!-- Required when the PR touches a security-class path (CONTRIBUTING.md; docs/m2/PLAN.md
§3.1), stubs included: crates/netcore-proto/src/{wire,token,replay,reliable,conn,keys};
crates/netcore-{lockstep,replication,async,sim}/src/wire/**;
crates/netcore-{lockstep,replication}/src/server/** and crates/netcore-async/src/session/**;
crates/netcore-{lockstep,replication}/src/client/**; crates/netcore-{io,server}/**;
ts/src/{net,security,lockstep,replication,async} and ts/examples/arena-*.ts; and
docs/PROTOCOL.md. The interim multi-agent adversarial review: lenses run, findings, each
finding's skeptic verdict, and the fix and regression test or the accepted reason. State
that the AI review is not independent review. -->
