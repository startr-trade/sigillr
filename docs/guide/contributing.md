# Taking part

## Licence

Sigillr is licensed under MIT OR Apache-2.0: see [LICENSE-MIT](../../LICENSE-MIT) and [LICENSE-APACHE](../../LICENSE-APACHE).

Contributions are licensed MIT OR Apache-2.0.

## Run the checks locally

`make help` lists the targets. Before you open a pull request, run what CI runs:

```sh
make ci
```

It runs the format check, the lint, the supply-chain check (`deny`), the cross-target check and the tests, cheapest first. `make ci` builds the test programs once with `make test-archive` and runs the test steps from that archive. You need the Rust toolchain pinned in `rust-toolchain.toml`.

## Find work

Planned work is on the public board: <https://github.com/startr-trade/sigillr-board>. Items move through Plan, Design, Develop, Test, Review and Released. The [roadmap](roadmap.md) lists the milestones.

## Report a bug or idea

Open an issue and use one of the templates. Say which version you run (`sigillr --version`).

## Report a vulnerability

Report it privately, as [SECURITY.md](../../SECURITY.md) describes. Never use an issue or a pull request.

## Not accepted

Sigillr does not accept changes that store private keys, issue certificates or hold personal data.
