# Local maintenance patch

Source is [stacksafe-macro 0.1.4](https://github.com/fast/stacksafe/tree/a5c029b7d3a5fe6771ecd79266b6e21313cfa174/stacksafe-macro), licensed under [Apache 2.0](LICENSE). The original crates.io archive SHA-256 is `172175341049678163e979d9107ca3508046d4d2a7c6682bee46ac541b17db69`. README.md comes from that archive. LICENSE comes from the same upstream revision.

Fieldglass replaced the callback and two abort diagnostics in src/lib.rs with syn errors and dropped proc-macro-error2 from the normalized manifest. That dependency produced a future incompatibility diagnostic with the pinned compiler. The expansion for a valid function is unchanged. Cargo builds the local source via the root patch table. Remove the patch when the GPUI dependency chain supports a maintained upstream replacement. Review this source separately during dependency updates because Cargo no longer checks its registry checksum.
