# Third-party code

- `nob.h`: [tsoding/nob.h](https://github.com/tsoding/nob.h/tree/746f47daa5776a4c93fade3ead8c82cd469670ec), unmodified, distributed under the supplied MIT/public-domain alternatives.
- `blake3/`: [BLAKE3 1.8.9](https://github.com/BLAKE3-team/BLAKE3/tree/3d2992d47ca48a023da9f20dd458d1dadc3ab895/c), the unmodified portable C sources and upstream licenses. This matches the version pinned by Scruple's Rust lockfile. Platform-specific SIMD backends are disabled initially.

- SQIsign verifier formulas and Level I E0 constants were checked and adapted from the MIT option of [`sqisign-verify 0.6.1`](https://docs.rs/crate/sqisign-verify/0.6.1). See `sqisign-rs.LICENSE`. The optional native verifier links the separately built [official C reference, Round 3](https://github.com/SQISign/the-sqisign/tree/6d017708db403bf83977fa70770fc4f7f9e9ff21); its source and license remain in that checkout.
