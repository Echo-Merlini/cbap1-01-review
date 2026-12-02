# Independent review: draft-pinto-cbap-1-01 (blind, text-only)

Status: INTERNAL DRAFT. Not shared. Echo / trustless-ai, 2 Dec 2026.

## Method
- Input: only the draft text, pinned at `pinned/draft-pinto-cbap-1-01.txt`,
  sha256 `abc09260c9034708c747ee268f7c884780fc61d35bc688d75b27e48a3de93279`
  (fetched from https://www.ietf.org/archive/id/draft-pinto-cbap-1-01.txt).
- Not consulted: the author's repository, reference code or vectors, and any other
  reviewer's work, including Pavlo's cold read. They stay unopened until our notes are frozen.
- Built in Python from the text:
  - strict Core Deterministic CBOR (`cbap1/dcbor.py`);
  - the https URI predicate from RFC 3986 ABNF (`cbap1/uri.py`);
  - Ed25519 with the six §5.2 subconditions in pure Python from RFC 8032 (`cbap1/ed25519_strict.py`);
  - B1–B22 with the §7.2.1 transitions (`cbap1/verify.py`);
  - a producer following the §5.4 order (`cbap1/build.py`).
- Prove it can fail:
  - `tests/test_all.py` reaches every one of the 22 reason codes with targeted mutations and checks the assigned field transitions.
  - It also runs the draft's own probes (Table 1 URIs, `a2186420201864`) and RFC 8032 test 1.
  - It checks Ed25519 strictness: S+L, small-order and mixed-order A/R, y≥p, and x=0 with sign 1. Signatures are cross-checked against OpenSSL.
  - `tests/mutants.py` weakens or removes one check at a time; every mutant must be killed by the suite.
- The verifier asserts the §6 rule "each semantic field transitions at most once" and the §7.1 step 3 claim "re-encoding equality is never the first failure". Neither assertion fired in any run.
- Results: 152/152 checks pass; 57/58 mutants killed. The one survivor (removing the duplicate-map-key check) is equivalent: under strictly increasing bytewise key order, a duplicate key already fails the order check, with the same reason. Mutant run 1 left six survivors, which exposed suite gaps (EV authorization digest, filing-window edges, P06 isolation, nested tag 18 at P01); all six are now closed. Both runs are logged (`mutants-run2.txt`).

## Where the text was enough
Almost everywhere. The boundary order, the per-boundary transitions and the closed vocabularies could be implemented without guessing. The only guesses are listed below. The positive-path result in §6 for verification_time < executed-at was reproduced field for field.

## Readings and questions (where we had to choose)
Phrased as questions; none is claimed to be a defect.

1. **"Members" of a map for MAX_COLLECTION_MEMBERS (§5.1).** Does a map's member count mean key/value pairs or data items (2 per pair)? The choice changes the first-failure reason. An outer bundle map with 33 pairs (66 items) gives `bundle_schema_invalid` under the pairs reading and `outer_encoding_invalid` under the items reading. We used pairs. Reproduced in our probe.
2. **Inclusive or exclusive end instants (§7.1 step 22).** The filing window is half-open `[executed-at, filing_deadline)`, yet `valid-until`, `expires-at` and `available-until` must be `>= filing_deadline`. If those are inclusive "last valid second" values, `>= filing_deadline - 1` would already cover the window. The text never says whether these three instants are inclusive. We implemented `>=` exactly as written.
3. **`discoverability = complete` on a failing path (§7.2.1, B14).** An unreferenced policy digest fails B14 but sets `discoverability = complete`. That reads as intended ("every referenced policy is present; something extra is too"). We'd like to confirm it is not meant to stay `indeterminate`.
4. **Extra COSE_Key members (§5.2, P07).** Admission checks kty, crv, x and alg if present, and ignores kid and key_ops. The text is silent on other members, for example a private `d` (-4) carried in a local trust entry. We accept them. Should a public-key trust entry carrying `d` be rejected, or is that outside CBAP-1?

## Cross-check against the author's material (later)
After freezing this file: run `vectors/cbap1-01-negative-v1` from the author's repository. The author says only that set is at -01, and issue #8 is a known gap. Then record every disagreement as text-enough / guessed / text-contradiction.
