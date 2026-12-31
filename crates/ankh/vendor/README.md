# Falcon

Thomas Pornin's [rust-fn-dsa](https://github.com/pornin/rust-fn-dsa) 0.3.0, which is
in the public domain, under the Unlicense. Its README is [UPSTREAM.md](UPSTREAM.md).

It's here because Ankh signs with **round 3 Falcon-512**. This version has it, as
`HASH_ID_ORIGINAL_FALCON`. 0.4.0 took it out, to follow what FN-DSA may become, so no
fix to a later version would reach this one.

**The Rust is unchanged.** Only the manifests are ours, and the crate `fn-dsa`, which
does nothing but export the others, is left out. Each `src/` is that of the crate
published with this SHA-256:

| Crate | |
| --- | --- |
| `fn-dsa-comm` | `28104bba227c79bff8ffe34dff7c5a5631fd790dfd4d4f0a84b01952ef7c6f46` |
| `fn-dsa-kgen` | `b8a04fe82799cc1550d32778b415648d1962a7b4b4860ff5f2e6ca32494fc9aa` |
| `fn-dsa-sign` | `4ffb7d9c94e56de7e64019849b3b6110b1495690da2e9e1decef8f1744b3bab4` |
| `fn-dsa-vrfy` | `bc96b904b213160c8804cc2642ccd15cb968318a64648fc5ca3edab9153cda2b` |

Nobody upstream looks after this version, so whoever changes Ankh does. Watch
upstream for fixes to what both versions share, and if a file here has to change, say
which and why in this file.
