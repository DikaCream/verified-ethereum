# EIP-8288 get_deps_hash scheme-confusion PoC

Supporting script for the research note `research/notes/eip8288-scheme-confusion.md`
on track `verified-ethereum`.

```sh
pip install pycryptodome
python3 scheme_confusion.py   # prints ALL_PASS and the five concrete facts
```

DEPS_HASH is instantiated as Keccak-256 for concreteness; the preimage-level bug
does not depend on that choice.
