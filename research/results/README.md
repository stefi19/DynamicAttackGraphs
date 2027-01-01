# Pilot measurements

Regenerate with `python3 scripts/summarize_pilots.py`. See the [protocol](../../BENCHMARKS.md) and [revision log](../../RESEARCH_PROGRESS.md).

Times are in µs. Update, query, combined and RSS are medians. Query includes only requested deliveries. Combined sums update and requested delivery per epoch before aggregation. Mean and nearest-rank P95 also use combined cost. RSS is in decimal MB. The M8 table splits the two chain operations that the plot pools. Compare like products within one pilot.

## [m5](m5.csv)

![m5 medians](m5.svg)

| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| chain 24 | membership | 1 | Fresh | 20 | 1561.562 | 12.334 | 1572.917 | 1547.331 | 2349.375 | 9.47 |
| chain 24 | membership | 1 | Live | 20 | 1667.333 | 11.291 | 1677.208 | 1708.458 | 1943.417 | 9.12 |
| chain 24 | slice | 1 | Explicit | 20 | 2045.313 | 25.250 | 2071.084 | 2137.879 | 2639.376 | 9.90 |
| chain 24 | slice | 1 | Rebuild | 20 | 2072.188 | 24.084 | 2097.354 | 2034.715 | 3134.792 | 10.11 |
| mixed 4 | membership | 1 | Fresh | 20 | 1279.854 | 10.667 | 1290.813 | 1318.621 | 1566.542 | 9.83 |
| mixed 4 | membership | 1 | Live | 20 | 737.312 | 10.291 | 748.125 | 780.564 | 967.708 | 9.38 |
| mixed 4 | slice | 1 | Explicit | 20 | 973.562 | 39.333 | 1011.917 | 1001.142 | 1216.542 | 10.44 |
| mixed 4 | slice | 1 | Rebuild | 20 | 1704.562 | 41.375 | 1740.499 | 1793.977 | 2032.376 | 10.60 |
| product 12 | membership | 1 | Fresh | 20 | 957.625 | 6.000 | 963.042 | 975.335 | 1139.500 | 9.33 |
| product 12 | membership | 1 | Live | 20 | 185.625 | 4.333 | 189.792 | 212.688 | 298.626 | 8.76 |
| product 12 | slice | 1 | Explicit | 20 | 295.792 | 166.562 | 463.646 | 490.742 | 655.167 | 9.89 |
| product 12 | slice | 1 | Rebuild | 20 | 1560.708 | 169.750 | 1732.000 | 1789.565 | 2072.041 | 10.46 |
| star 32 | membership | 1 | Fresh | 20 | 1059.229 | 21.688 | 1080.333 | 1140.408 | 1423.000 | 9.62 |
| star 32 | membership | 1 | Live | 20 | 271.791 | 21.854 | 293.562 | 324.341 | 490.458 | 9.02 |
| star 32 | slice | 1 | Explicit | 20 | 513.062 | 5.875 | 523.646 | 534.904 | 748.166 | 9.75 |
| star 32 | slice | 1 | Rebuild | 20 | 1700.979 | 4.208 | 1705.751 | 1754.121 | 2024.834 | 10.45 |

## [m6](m6.csv)

![m6 medians](m6.svg)

| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| product 2 | all | 1 | Explicit | 20 | 279.583 | 4.021 | 283.021 | 305.750 | 433.916 | 9.50 |
| product 2 | all | 1 | Factorised | 20 | 195.708 | 3.897 | 199.813 | 226.086 | 353.458 | 8.96 |
| product 2 | all | 1 | Indexed | 20 | 211.917 | 7.146 | 219.938 | 243.950 | 349.375 | 8.95 |
| product 2 | all | 1 | Rebuild | 20 | 1158.062 | 4.062 | 1161.729 | 1305.185 | 2099.876 | 10.11 |
| product 32 | all | 1 | Explicit | 20 | 441.438 | 292.875 | 732.833 | 757.688 | 903.125 | 12.28 |
| product 32 | all | 1 | Factorised | 20 | 204.688 | 307.353 | 519.375 | 544.033 | 760.501 | 10.37 |
| product 32 | all | 1 | Indexed | 20 | 191.479 | 323.916 | 526.895 | 551.258 | 635.833 | 10.57 |
| product 32 | all | 1 | Rebuild | 20 | 5461.708 | 294.729 | 5762.854 | 5827.542 | 6246.208 | 13.20 |

## [m7](m7.csv)

![m7 medians](m7.svg)

| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| mixed 4 | slice | 1 | Explicit | 20 | 1117.562 | 45.770 | 1161.854 | 1169.854 | 1573.917 | 10.53 |
| mixed 4 | slice | 1 | Factorised | 20 | 799.208 | 41.188 | 839.770 | 856.783 | 1005.458 | 10.11 |
| mixed 4 | slice | 1 | Indexed | 20 | 812.437 | 46.062 | 852.750 | 884.144 | 1114.375 | 9.93 |
| mixed 4 | slice | 1 | Selective | 20 | 864.375 | 41.188 | 893.020 | 941.985 | 1157.417 | 10.11 |
| mixed 4 | slice | 5 | Explicit | 20 | 1061.792 | 49.250 | 1061.792 | 1113.471 | 1574.458 | 10.61 |
| mixed 4 | slice | 5 | Factorised | 20 | 814.000 | 53.271 | 829.167 | 846.494 | 1013.750 | 10.10 |
| mixed 4 | slice | 5 | Indexed | 20 | 861.980 | 62.084 | 861.980 | 882.896 | 1205.959 | 9.86 |
| mixed 4 | slice | 5 | Selective | 20 | 982.333 | 41.709 | 982.333 | 953.667 | 1112.625 | 10.08 |
| product 16 | slice | 1 | Explicit | 20 | 339.583 | 302.062 | 619.708 | 658.939 | 839.583 | 10.40 |
| product 16 | slice | 1 | Factorised | 20 | 192.583 | 314.812 | 498.125 | 525.006 | 628.875 | 9.73 |
| product 16 | slice | 1 | Indexed | 20 | 230.354 | 304.042 | 537.833 | 556.758 | 715.999 | 9.74 |
| product 16 | slice | 1 | Selective | 20 | 512.875 | 300.958 | 815.062 | 817.285 | 957.292 | 10.18 |
| product 16 | slice | 5 | Explicit | 20 | 311.708 | 335.584 | 367.396 | 419.758 | 611.791 | 10.34 |
| product 16 | slice | 5 | Factorised | 20 | 218.603 | 341.042 | 251.208 | 312.458 | 531.167 | 9.63 |
| product 16 | slice | 5 | Indexed | 20 | 207.500 | 354.729 | 243.188 | 298.504 | 537.459 | 9.63 |
| product 16 | slice | 5 | Selective | 20 | 460.334 | 331.667 | 494.104 | 559.038 | 900.792 | 10.12 |
| star 64 | slice | 1 | Explicit | 20 | 503.500 | 4.667 | 510.750 | 555.802 | 922.292 | 10.76 |
| star 64 | slice | 1 | Factorised | 20 | 313.521 | 5.167 | 317.938 | 352.427 | 561.625 | 10.70 |
| star 64 | slice | 1 | Indexed | 20 | 321.812 | 4.375 | 327.688 | 334.967 | 485.958 | 10.22 |
| star 64 | slice | 1 | Selective | 20 | 298.500 | 2.771 | 299.396 | 318.127 | 445.917 | 10.26 |
| star 64 | slice | 5 | Explicit | 20 | 374.521 | 7.875 | 374.521 | 419.285 | 643.250 | 10.58 |
| star 64 | slice | 5 | Factorised | 20 | 282.271 | 6.417 | 283.292 | 311.252 | 487.166 | 10.71 |
| star 64 | slice | 5 | Indexed | 20 | 286.688 | 9.979 | 294.647 | 338.967 | 625.125 | 10.23 |
| star 64 | slice | 5 | Selective | 20 | 288.834 | 4.167 | 289.563 | 319.365 | 462.082 | 10.26 |

## [m8](m8.csv)

![m8 medians](m8.svg)

| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| chain 24 cut | membership | 1 | Fresh | 10 | 868.563 | 5.917 | 874.918 | 923.104 | 1119.209 | 9.64 |
| chain 24 cut | membership | 1 | Live | 10 | 1608.875 | 5.729 | 1615.208 | 1633.412 | 1766.625 | 9.40 |
| chain 24 cut | membership | 1 | Worklist | 10 | 32.334 | 5.875 | 37.959 | 69.625 | 329.791 | 3.03 |
| chain 24 restore | membership | 1 | Fresh | 10 | 2220.250 | 15.688 | 2235.937 | 2274.733 | 2565.167 | 9.64 |
| chain 24 restore | membership | 1 | Live | 10 | 1603.354 | 15.209 | 1618.562 | 1660.758 | 2029.417 | 9.40 |
| chain 24 restore | membership | 1 | Worklist | 10 | 38.042 | 15.166 | 53.230 | 62.287 | 100.708 | 3.03 |
| mixed 4 | membership | 1 | Fresh | 20 | 1312.062 | 11.417 | 1321.854 | 1371.752 | 1648.292 | 9.99 |
| mixed 4 | membership | 1 | Live | 20 | 826.271 | 11.146 | 835.000 | 811.488 | 1040.501 | 9.66 |
| mixed 4 | membership | 1 | Worklist | 20 | 40.062 | 10.791 | 50.833 | 53.256 | 67.625 | 3.22 |
| star 1024 | membership | 1 | Fresh | 20 | 11527.083 | 762.292 | 12316.999 | 12398.331 | 12912.167 | 18.87 |
| star 1024 | membership | 1 | Live | 20 | 380.209 | 749.605 | 1146.834 | 1148.286 | 1388.166 | 16.39 |
| star 1024 | membership | 1 | Worklist | 20 | 1560.604 | 745.229 | 2302.959 | 2320.308 | 2338.375 | 6.32 |
| star 32 | membership | 1 | Fresh | 20 | 1068.083 | 21.438 | 1089.167 | 1121.064 | 1356.458 | 9.95 |
| star 32 | membership | 1 | Live | 20 | 224.771 | 18.750 | 242.355 | 281.371 | 422.501 | 9.26 |
| star 32 | membership | 1 | Worklist | 20 | 54.083 | 19.855 | 73.250 | 77.560 | 118.750 | 3.20 |

## [stream](stream.csv)

![stream medians](stream.svg)

| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| stream 4 | slice | 1 | Explicit | 400 | 420.041 | 0.834 | 421.917 | 457.114 | 860.542 | 11.17 |
| stream 4 | slice | 1 | Factorised | 400 | 326.042 | 0.730 | 328.063 | 341.508 | 592.792 | 10.60 |
| stream 4 | slice | 1 | Indexed | 400 | 330.625 | 0.833 | 333.667 | 364.274 | 705.834 | 10.49 |
| stream 4 | slice | 1 | Selective | 400 | 309.875 | 0.500 | 311.375 | 330.900 | 576.750 | 10.68 |

Of 55 batches with unchanged membership, 2 changed the application graph.

### Median combined latency by seed in µs

| Mode | 101 | 102 | 103 | 104 |
|---|---:|---:|---:|---:|
| Explicit | 515.625 | 380.979 | 397.938 | 436.042 |
| Factorised | 376.479 | 317.188 | 286.938 | 331.854 |
| Indexed | 337.916 | 296.104 | 305.270 | 401.271 |
| Selective | 309.979 | 290.437 | 307.562 | 340.375 |
