# Security

netcore is **experimental**. Its security-class code has had adversarial review by AI models and extensive testing, and **no independent human review**. Don't protect anything valuable with it yet.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: this repository's **Security** tab, then **Report a vulnerability**. Please don't open a public issue. Include the commit, what an attacker can do, and steps or an input that shows it.

This is a spare-time project: there is no bounty and no promised response time. Only `main` gets fixes.

## What is in scope

Anything that lets a network peer crash a process, read or forge another player's traffic, replay a session, amplify traffic towards a third party, or make one participant degrade another. The design's stated limits are in [docs/SPEC.md](docs/SPEC.md) §4.5.

## Known weaknesses

These are documented and not fixed. Reports that improve on them are welcome.

- **Wire v1: new joins can be locked out.** About 20,000 spoofed connection requests a second did it in half of the simulated runs, and 100,000 did it in all of them. Wire v2 replaces the state this fills with a stateless challenge.
- **Wire v1: a hostile connected peer can make the sender send far more than it receives:** 72 to 976 times as much in the reference implementation's tests. Wire v2's circuit breaker limits this; a peer that stays under its trip point can still draw up to 3.3 times.
- **Wire v2: the shared packet-verification budget can be drained.** A connected client sending about 48 Mbit/s of junk, together with someone forging packets from a victim's address who also knows its connection ID, made the victim lose 1,441 of 1,800 datagrams in simulation.

**Use wire v2.** Wire v1 is kept as a tested baseline and is not meant for the internet.
