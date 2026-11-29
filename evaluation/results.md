# Evaluation results

Samples: `samples/vulnerable_app` (64 labelled vulnerabilities, 4 of them marked hard, 17 safe decoy lines) and `samples/safe_app` (no vulnerabilities).

These samples were written together with the tool. The numbers show that the pipeline works end to end; they are not an unbiased benchmark.

| Configuration | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Bandit only (Python baseline) | 15 | 3 | 49 | 0.833 | 0.234 | 0.366 |
| Pattern rules + secrets | 44 | 2 | 20 | 0.957 | 0.688 | 0.800 |
| + Python AST taint engine | 61 | 2 | 3 | 0.968 | 0.953 | 0.961 |
| All static engines | 61 | 5 | 3 | 0.924 | 0.953 | 0.938 |
| All static, strict mode (confirmed only) | 42 | 0 | 22 | 1.000 | 0.656 | 0.792 |

## Missed (All static engines)

- `app.py:142` CWE-639 (hard): missing ownership check (IDOR) - a logic flaw
- `index.php:38` CWE-621 (hard): parse_str without a result array overwrites variables
- `server.js:72` CWE-1321 (hard): prototype pollution in a recursive merge

## False positives (All static engines)

- `safe_app/index.php:17` CWE-98 File inclusion using a variable path (engines: rules)
- `safe_app/app.py:116` CWE-78 subprocess call with shell=True seems safe, but may be changed in the future, consider rewriting without shell (engines: bandit)
- `safe_app/app.py:26` CWE-798 Possible hardcoded password: 'https://auth.example.com/oauth/token' (engines: bandit)
- `safe_app/index.php:23` CWE-327 Weak hash function (MD5 / SHA-1) (engines: rules)
- `app.py:131` CWE-338 Standard pseudo-random generators are not suitable for security/cryptographic purposes. (engines: bandit)
