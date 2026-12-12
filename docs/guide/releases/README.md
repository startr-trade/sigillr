# Release notes

One page per release, named `v<version>.md` and written when the release is cut. Newest first.
- [v0.2.3](v0.2.3.md)
- [v0.2.2](v0.2.2.md)
- [v0.2.1](v0.2.1.md)
- [v0.2.0](v0.2.0.md)
- [v0.1.1](v0.1.1.md)
- [v0.1.0](v0.1.0.md)

## How a release is published

A release is cut in two steps: a dry run on main, then the tag. The tag's run builds the archives, scans
them, publishes the crates to crates.io and creates the GitHub release. When a successful dry run of the
same commit on main exists, the tag's run reuses that run's archives instead of building them again: it
checks their checksums and attests them itself, so the attestation names the tag's run.

crates.io lets a new set of crate names through five at once and then one every ten minutes. The first
publish of a set of thirteen new names therefore takes about 80 minutes, and the job is allowed 150. A
later release of the same names has no such wait.

A job that stops, for the limit or for any other refusal, is safe to re-run: it skips the crates that are
already on crates.io at their version, starts at the first one that is not, checks the index at the end,
and uploads to the GitHub release if it already exists.
