# Project scope

Linux hardening review candidate; Python 3.11+ standard library only.
Run `python3 -m unittest discover -s tests -v` and `python3 -m py_compile *.py`.
Render into a new directory with `python3 render.py example.json OUTPUT`.
Never apply generated policy, load audit rules, change accounts, or contact alert services during tests.
Instance identities and paths stay outside this public core. No privileged Docker passthrough.
