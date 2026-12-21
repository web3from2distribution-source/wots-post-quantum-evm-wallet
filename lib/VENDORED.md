# Vendored dependencies

Vendored (not submodules) so this repository replays exactly from the bytes
with no network fetch. Only the dependency closure used by `src/`, `test/`,
and `script/` is included; files are unmodified from upstream.

| Library | Tag | Upstream commit | Upstream |
|---|---|---|---|
| forge-std | v1.18.0 | 429be6ed31a005436cf769b5919680a53d3cefac | https://github.com/foundry-rs/forge-std |
| OpenZeppelin Contracts | v5.7.0 | cab19933c33c2ad1d4c7a84864a3601dddfd16f3 | https://github.com/OpenZeppelin/openzeppelin-contracts |

Licenses: see `lib/forge-std/LICENSE-MIT` (MIT) and
`lib/openzeppelin-contracts/LICENSE` (MIT).

Remappings (unchanged): `forge-std/=lib/forge-std/src/`,
`@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/`.
