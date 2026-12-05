# cbap1-01-review

An independent, text-only implementation and review of
[draft-pinto-cbap-1-01](https://datatracker.ietf.org/doc/draft-pinto-cbap-1/01/)
(Contestability Binding Application Profile 1).

- The draft text is the only input. It is pinned in `pinned/` with
  sha256 `abc09260c9034708c747ee268f7c884780fc61d35bc688d75b27e48a3de93279`.
- The verifier (B1–B22, the 17-member result) was written before the author's repository or any other review was opened. The notes were frozen at tag `notes-frozen-before-author-vectors`, before the author's corpus was read.
- Findings, method and the cross-check are in [FINDINGS.md](FINDINGS.md).

## Results

| Check | Result |
|---|---|
| Own prove-it-can-fail suite (`tests/test_all.py`) | 155/155 |
| Verifier mutants (`tests/mutants.py`) | 57/58 killed; the survivor is explained in FINDINGS |
| Author corpus `cbap1-01-negative-v1` at 65f3b7ee (`tests/run_author_vectors.py`) | 185/185, all result members |
| Author corpus `cbap1-01-negative-v2` at 382d63c | 186/186 |
| Author corpus `cbap1-01-negative-v3` at f989acd5 | 220/220 after one fix on our side (IPvFuture `V`, see FINDINGS) |

## Reproduce

Python 3.12 or newer. Only the standard library is needed; `cryptography` is optional and is used for an OpenSSL signature cross-check.

```sh
python3 -m tests.test_all
python3 tests/mutants.py            # a few minutes
git clone https://github.com/CryptoGeekPT/draft-pinto-cbap-1 /tmp/cbap-author
git -C /tmp/cbap-author checkout 65f3b7eea4be4727ed0c79bb88f56961b9f13b69
python3 -I tests/run_author_vectors.py /tmp/cbap-author/vectors/cbap1-01-negative-v1
```

The corpus runner reads the author's files as data only, and checks every artifact and context digest against its manifest before use.

## Scope

This is an offline research verifier. It is not constant-time, not production software, and makes no claim of complete conformance. All keys in the tests are public test material.

Code and notes: CC0-1.0. The pinned draft text is the IETF Internet-Draft as published, under its own terms (BCP 78/79).
