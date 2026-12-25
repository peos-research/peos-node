Cryptography, unchanged from its projects; only the files the build needs.

| Directory | Project | Version |
|---|---|---|
| `mlkem` | https://github.com/pq-code-package/mlkem-native, `mlkem/` without the assembly | v2.1.0, 4d69d6b0358e678e3a694ea1bb8404a41770f68e |
| `mldsa` | https://github.com/pq-code-package/mldsa-native, `mldsa/` without the assembly | v2.1.0, c9999d77599a9f0f0281ad745ad59a83f177b22c |
| `slhdsa` | https://github.com/pq-code-package/slhdsa-c | 4d41884ab277ad7511fdc54123744a565b79b9a1 |
| `monocypher` | https://github.com/LoupVaillant/Monocypher, `src/` | 4.0.2, 0d85f98c9d9b0227e42cf795cb527dff372b40a4 |

slhdsa-c calls itself work in progress. It is used only to verify, on
public data, and every file it checks must also have a valid ML-DSA-87
signature.
