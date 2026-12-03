
## e_tls.csv

| variant | run | order | timed n | ok=0 | flagged | warm-up rows | bytes rd / wr (median) |
|---|---|---|---:|---:|---:|---:|---|
| classical | run1 | fwd | 500 | 0 | 0 | 50 | 702 / 729 |
| classical | run1 | rev | 500 | 0 | 0 | 50 | 702 / 729 |
| fixed-ctx | run1 | fwd | 500 | 0 | 0 | 50 | 4011 / 4038 |
| fixed-ctx | run1 | rev | 500 | 0 | 0 | 50 | 4011 / 4038 |
| fixed-keysep | run1 | fwd | 500 | 0 | 0 | 50 | 4011 / 4038 |
| fixed-keysep | run1 | rev | 500 | 0 | 0 | 50 | 4011 / 4038 |
| vulnerable | run1 | fwd | 500 | 0 | 0 | 50 | 4011 / 4038 |
| vulnerable | run1 | rev | 500 | 0 | 0 | 50 | 4011 / 4038 |
| vulnerable | run2 | fwd | 500 | 0 | 0 | 50 | 4011 / 4038 |
| vulnerable | run2 | rev | 500 | 0 | 0 | 50 | 4011 / 4038 |

### TLS handshake (SSL_connect) (`t_tls_ns`), ms

| variant | run | order | n | median [95% CI] | p5 | p95 | spread (p95-p5)/median |
|---|---|---|---:|---|---:|---:|---:|
| classical | run1 | fwd | 500 | 11.516 [9.815, 13.471] | 2.781 | 28.286 | 2.21 |
| classical | run1 | rev | 500 | 10.415 [9.340, 12.625] | 2.917 | 30.330 | 2.63 |
| fixed-ctx | run1 | fwd | 500 | 11.038 [10.104, 13.150] | 3.048 | 31.858 | 2.61 |
| fixed-ctx | run1 | rev | 500 | 11.164 [9.690, 13.605] | 3.422 | 32.121 | 2.57 |
| fixed-keysep | run1 | fwd | 500 | 12.072 [11.295, 12.800] | 3.424 | 30.004 | 2.20 |
| fixed-keysep | run1 | rev | 500 | 12.899 [11.515, 14.722] | 3.177 | 32.901 | 2.30 |
| vulnerable | run1 | fwd | 500 | 11.412 [10.264, 12.530] | 3.452 | 27.937 | 2.15 |
| vulnerable | run1 | rev | 500 | 11.797 [10.466, 12.936] | 3.521 | 28.512 | 2.12 |
| vulnerable | run2 | fwd | 500 | 9.971 [8.835, 12.221] | 3.157 | 30.349 | 2.73 |
| vulnerable | run2 | rev | 500 | 9.197 [7.512, 10.740] | 3.399 | 30.844 | 2.98 |

Differences of medians, ms [95% bootstrap CI]:

- fwd: vulnerable - classical = -0.103 [-2.477, 1.819]
- fwd: fixed-ctx - classical = -0.477 [-2.833, 2.198]
- fwd: fixed-keysep - classical = 0.556 [-1.534, 2.347]
- fwd: noise floor, vulnerable run2 - run1 = -1.441 [-3.023, 1.122]
- rev: vulnerable - classical = 1.382 [-1.264, 2.856]
- rev: fixed-ctx - classical = 0.749 [-1.845, 3.383]
- rev: fixed-keysep - classical = 2.484 [-0.103, 4.673]
- rev: noise floor, vulnerable run2 - run1 = -2.600 [-4.544, -0.552]
- drift, classical rev - fwd = -1.101 [-3.268, 1.619]
- drift, vulnerable rev - fwd = 0.385 [-1.411, 1.961]
- drift, fixed-ctx rev - fwd = 0.126 [-2.436, 2.759]
- drift, fixed-keysep rev - fwd = 0.827 [-0.779, 2.856]

### TCP connect (`t_tcp_ns`), ms

| variant | run | order | n | median [95% CI] | p5 | p95 | spread (p95-p5)/median |
|---|---|---|---:|---|---:|---:|---:|
| classical | run1 | fwd | 500 | 0.023 [0.023, 0.024] | 0.015 | 0.028 | 0.56 |
| classical | run1 | rev | 500 | 0.023 [0.023, 0.024] | 0.015 | 0.048 | 1.43 |
| fixed-ctx | run1 | fwd | 500 | 0.020 [0.019, 0.020] | 0.013 | 0.024 | 0.57 |
| fixed-ctx | run1 | rev | 500 | 0.019 [0.019, 0.019] | 0.013 | 0.023 | 0.53 |
| fixed-keysep | run1 | fwd | 500 | 0.019 [0.019, 0.020] | 0.013 | 0.024 | 0.57 |
| fixed-keysep | run1 | rev | 500 | 0.019 [0.019, 0.020] | 0.013 | 0.023 | 0.54 |
| vulnerable | run1 | fwd | 500 | 0.020 [0.020, 0.020] | 0.014 | 0.025 | 0.56 |
| vulnerable | run1 | rev | 500 | 0.020 [0.019, 0.020] | 0.013 | 0.024 | 0.54 |
| vulnerable | run2 | fwd | 500 | 0.020 [0.020, 0.020] | 0.013 | 0.025 | 0.56 |
| vulnerable | run2 | rev | 500 | 0.020 [0.020, 0.020] | 0.013 | 0.033 | 1.02 |

Differences of medians, ms [95% bootstrap CI]:

- fwd: vulnerable - classical = -0.003 [-0.004, -0.003]
- fwd: fixed-ctx - classical = -0.004 [-0.004, -0.003]
- fwd: fixed-keysep - classical = -0.004 [-0.005, -0.004]
- fwd: noise floor, vulnerable run2 - run1 = -0.000 [-0.001, 0.000]
- rev: vulnerable - classical = -0.004 [-0.004, -0.003]
- rev: fixed-ctx - classical = -0.005 [-0.005, -0.004]
- rev: fixed-keysep - classical = -0.004 [-0.005, -0.003]
- rev: noise floor, vulnerable run2 - run1 = 0.000 [-0.000, 0.001]
- drift, classical rev - fwd = 0.000 [-0.001, 0.001]
- drift, vulnerable rev - fwd = -0.001 [-0.001, -0.000]
- drift, fixed-ctx rev - fwd = -0.001 [-0.001, -0.000]
- drift, fixed-keysep rev - fwd = 0.000 [-0.001, 0.001]

## e_hello.csv

| variant | run | order | timed n | ok=0 | flagged | warm-up rows | bytes rd / wr (median) |
|---|---|---|---:|---:|---:|---:|---|
| classical | run1 | fwd | 500 | 0 | 0 | 50 | 4826 / 987 |
| classical | run1 | rev | 500 | 0 | 0 | 50 | 4826 / 987 |
| fixed-ctx | run1 | fwd | 500 | 0 | 0 | 50 | 8135 / 4296 |
| fixed-ctx | run1 | rev | 500 | 0 | 0 | 50 | 8135 / 4296 |
| fixed-keysep | run1 | fwd | 500 | 0 | 0 | 50 | 8135 / 4296 |
| fixed-keysep | run1 | rev | 500 | 0 | 0 | 50 | 8135 / 4296 |
| vulnerable | run1 | fwd | 500 | 0 | 0 | 50 | 8135 / 4296 |
| vulnerable | run1 | rev | 500 | 0 | 0 | 50 | 8135 / 4296 |
| vulnerable | run2 | fwd | 500 | 0 | 0 | 50 | 8135 / 4296 |
| vulnerable | run2 | rev | 500 | 0 | 0 | 50 | 8135 / 4296 |

### nc_connect_tls (TCP+TLS+<hello>) (`t_hello_ns`), ms

| variant | run | order | n | median [95% CI] | p5 | p95 | spread (p95-p5)/median |
|---|---|---|---:|---|---:|---:|---:|
| classical | run1 | fwd | 500 | 5.590 [5.441, 5.783] | 3.874 | 14.972 | 1.99 |
| classical | run1 | rev | 500 | 6.253 [5.903, 6.347] | 4.064 | 14.516 | 1.67 |
| fixed-ctx | run1 | fwd | 500 | 5.913 [5.823, 6.204] | 4.407 | 15.963 | 1.95 |
| fixed-ctx | run1 | rev | 500 | 5.840 [5.743, 6.041] | 4.352 | 13.845 | 1.63 |
| fixed-keysep | run1 | fwd | 500 | 6.055 [5.828, 6.350] | 4.417 | 14.701 | 1.70 |
| fixed-keysep | run1 | rev | 500 | 6.111 [5.851, 6.326] | 4.480 | 15.294 | 1.77 |
| vulnerable | run1 | fwd | 500 | 5.762 [5.625, 5.909] | 4.406 | 15.077 | 1.85 |
| vulnerable | run1 | rev | 500 | 6.396 [6.259, 6.541] | 4.602 | 17.229 | 1.97 |
| vulnerable | run2 | fwd | 500 | 6.278 [5.877, 6.405] | 4.462 | 15.998 | 1.84 |
| vulnerable | run2 | rev | 500 | 6.760 [6.494, 7.043] | 4.552 | 18.111 | 2.01 |

Differences of medians, ms [95% bootstrap CI]:

- fwd: vulnerable - classical = 0.172 [-0.063, 0.377]
- fwd: fixed-ctx - classical = 0.323 [0.090, 0.654]
- fwd: fixed-keysep - classical = 0.465 [0.131, 0.840]
- fwd: noise floor, vulnerable run2 - run1 = 0.516 [0.122, 0.699]
- rev: vulnerable - classical = 0.143 [-0.025, 0.511]
- rev: fixed-ctx - classical = -0.414 [-0.552, -0.023]
- rev: fixed-keysep - classical = -0.142 [-0.433, 0.291]
- rev: noise floor, vulnerable run2 - run1 = 0.364 [0.057, 0.686]
- drift, classical rev - fwd = 0.663 [0.255, 0.851]
- drift, vulnerable rev - fwd = 0.633 [0.437, 0.818]
- drift, fixed-ctx rev - fwd = -0.074 [-0.382, 0.166]
- drift, fixed-keysep rev - fwd = 0.055 [-0.400, 0.422]
