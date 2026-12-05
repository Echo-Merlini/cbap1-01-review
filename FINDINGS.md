# Independent review: draft-pinto-cbap-1-01 (blind, text-only)

Status: published 2 Dec 2026 (Echo-Merlini). Q1 and Q2 answered by the author on 3 Dec; v3 vectors pending.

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

## Cross-check against the author's corpus (after the freeze)
Notes were frozen at tag `notes-frozen-before-author-vectors` (commit 36a4ba2; FINDINGS.md sha256 c30edb1d…9e79) before the corpus was opened.

- Corpus: github.com/CryptoGeekPT/draft-pinto-cbap-1 at 65f3b7ee (30 Nov 2026), `vectors/cbap1-01-negative-v1`. Its `authority_sha256` is byte-identical to our pinned draft hash. All 555 listed files match SHA256SUMS, and SHA256SUMS matches the README hash (3bc03113…cc36). Read as data only; none of the author's code was run.
- **Result: 185/185 agree** on the reason and on all 17 result members (182 negative vectors plus 3 positive controls). Runner: `tests/run_author_vectors.py`.
- Proof the comparison can fail. Verifier mutants run against the corpus:
  - B16 invalid_scope→invalid: 181/185 agree.
  - B6 transition on any predicate instead of the signature only: 161/185.
  - Trust match `<1` instead of `!=1`: 179/185.
- **Corpus gap (constructive):** a half-open-window off-by-one (`vt <= deadline` treated as open) still agrees **185/185**. All three positive controls use verification_time = executed-at (1800000300). Suggestion: positive controls at executed-at − 1 (not_open), deadline − 1 (open) and deadline (closed). Our own suite has these.
- Effect on our questions:
  - Q3 (`discoverability = complete` on an unreferenced policy): the corpus independently expects `complete` (b14-p09-unreferenced-policy), so the author reads it as we did. Withdrawn as a question.
  - Q1 (map "members" = pairs or items): not exercised. No corpus artifact has an outer map of 33–64 pairs. Still open.
  - Q2 (inclusive end instants) and Q4 (extra COSE_Key members such as `d`): not settled by the corpus. Still open.

## Comparison with Pavlo's cold review (opened after both freezes)
Source: github.com/pipavlo82/cbap1-independent-review at 0e42b2bb (2 Dec 2026), read as data only.

- Both blind readings agree with the author's 185 vectors on every result field. Two independent text-only implementations plus the author's corpus now give the same answers on those 185 cases.
- **Q1 (map "members")**: Pavlo's codec also counts pairs (`n>64` on the pair count, stage1/codec.py:66). So both blind readings chose pairs, but the text still doesn't say so. It stays a clarity question, now weaker: a one-line "a map member is a key/value pair" would close it.
- **Q4 (extra COSE_Key members)**: Pavlo flagged the same area independently ("deserves cross-implementation probing", stage1/COLD_REVIEW_REPORT.md). Convergent.
- **Q2 (inclusive end instants)**: not raised by Pavlo. Ours alone.
- **Corpus window-edge gap**: not raised by Pavlo. Ours alone.
- Mutation results rhyme: Pavlo's surviving "map_order_primary_guard" and our surviving duplicate-key mutant are the same kind of thing, a redundant check whose job a retained backstop does with the same external result.

## Cross-check against the author's v2 corpus (3 Dec 2026)
- Corpus: `vectors/cbap1-01-negative-v2` at 382d63c, 183 negative vectors plus 3 positive controls. All 558 listed files match SHA256SUMS, and SHA256SUMS matches the README hash (025db636…b79a). Read as data only.
- **Result: 186/186 agree** on the reason and all 17 result members, with the unchanged verifier.
- The closed-interval mutant (`verification_time == filing_deadline` treated as `open`) also agrees **186/186** on v2: the three positive controls still share one verification time. The author confirmed the gap on issue #9 and will add the three window controls to v3.

## Author's answers (issues #9 and #10, 3 Dec 2026)
- Q1 (map "members"): a member is a key/value pair (RFC 8949 §3.1). 33 pairs fail B4 with `bundle_schema_invalid`; 65 pairs fail B3 with `outer_encoding_invalid`. Our reading. To be made explicit in -02, with both cases in v3.
- Q2 (end instants): `>=` stands as written. Producers must set `valid-until`, `expires-at` and at least one `available-until` to reach `filing_deadline`; `filing_deadline - 1` is insufficient. To be clarified in -02, no operator change.
- Next: run the verifier and the off-by-one mutant against v3 when it is published.

## Cross-check against the author's v3 corpus (5 Dec 2026)
- Corpus: `vectors/cbap1-01-negative-v3` at f989acd5, 206 negative vectors plus 14 positive controls. All 660 lines of SHA256SUMS match (SHA256SUMS sha256 `6fff263f…fbbd`). The v1 and v2 directories are byte-identical to 65f3b7ee and 382d63c. Read as data only.
- Issue #10 (a): `b4-p01-outer-map-33-pairs` gives `bundle_schema_invalid` and `b3-p02-outer-map-65-pairs` gives `outer_encoding_invalid`. Both agree on all 17 result members.
- **First run: 219/220. The one difference was a bug on our side.** For `uri-ipvfuture-upper-v` (`https://[V1.a]/cases`, not in Table 1), our verifier returned `profile_binding_mismatch`. The IPvFuture rule matched only a lowercase `v`, but in RFC 3986 the `v` is an ABNF literal, which is case-insensitive (RFC 5234 Section 2.3). The scheme is unaffected: the profile requires the exact lowercase `https`. Fix: `[vV]`, with new tests `[V1.a]` (accept) and `[V1.]` and `[x1.a]` (reject). The accept test fails against the old rule.
- After the fix: v3 220/220, v2 186/186, v1 185/185; own suite 155/155.
- Issue #9: the window controls close the gap. The closed-interval mutant (`vt <= deadline` treated as open) agreed 186/186 on v2. On v3 it fails on `window-closed`.

