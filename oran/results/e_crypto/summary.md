TLS handshake (`SSL_connect`) against an immediate-response mutual-TLS `openssl s_server`, 4 variants interleaved. ms.

| variant | n | p5 | median [95% CI] | p95 |
|---|---:|---:|---|---:|
| classical | 1000 | 1.449 | 2.095 [2.045, 2.164] | 9.164 |
| vulnerable | 1000 | 1.791 | 2.635 [2.561, 2.698] | 5.986 |
| fixed-ctx | 1000 | 1.772 | 2.529 [2.466, 2.593] | 5.696 |
| fixed-keysep | 1000 | 1.798 | 2.615 [2.567, 2.700] | 6.660 |

Difference of medians vs classical, ms [95% bootstrap CI]:

- vulnerable - classical = +0.540 [+0.436, +0.624]
- fixed-ctx - classical = +0.434 [+0.340, +0.517]
- fixed-keysep - classical = +0.521 [+0.431, +0.619]
