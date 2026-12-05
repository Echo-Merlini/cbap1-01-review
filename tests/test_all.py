"""Prove-it-can-fail suite for the blind CBAP-1 -01 verifier.

Every reason code B1..B22 is reached by a targeted mutation, each with the exact
semantic-field transitions the draft's Section 7.2.1 assigns. Run: python3 -m tests.test_all
"""
import hashlib
import sys

from cbap1.build import build, default_trust, ATP, KIDS, SEEDS, cose_key, sign1
from cbap1.dcbor import CMap, Tag, encode, decode, DecodeError
from cbap1.uri import is_cbap1_uri
from cbap1 import ed25519_strict as ed
from cbap1.verify import verify, INITIAL, EXPECTED_ABP

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("FAIL", name, extra)


def run(over=None, vt=1500, atp=ATP, trust=None, raw=None):
    if raw is None:
        raw, _ = build(over)
    return verify(raw, vt, atp, default_trust() if trust is None else trust)


def expect(name, r, reason, **fields):
    d = r.as_dict()
    ok = d["reasons"] == ([reason] if reason else [])
    for k, v in fields.items():
        ok = ok and d[k] == v
    check(name, ok, "got %s %s; want %s %s" % (d["reasons"], {k: d[k] for k in fields}, reason, fields))


sha = lambda b: hashlib.sha256(b).digest()

# ---------- encoding probes from the draft ----------
check("probe a2186420201864", encode(CMap([(100, -1), (-1, 100)])).hex() == "a2186420201864")
try:
    decode(bytes.fromhex("a2201864186420"))
    check("length-first map rejected", False)
except DecodeError:
    check("length-first map rejected", True)

for hx, why in [("1817", "non-shortest uint"), ("5f40ff", "indefinite bstr"), ("f93c00", "half float"),
                ("f7", "undefined"), ("f0", "simple 16"), ("62c328", "bad utf-8"), ("a20101" + "0102", "duplicate key"),
                ("4201", "truncated"), ("0000", "trailing"), ("c240", "tag at no-tag boundary")]:
    try:
        decode(bytes.fromhex(hx))
        check("decoder rejects " + why, False)
    except DecodeError:
        check("decoder rejects " + why, True)
# depth: 32 nested arrays ok, 33 rejected
check("depth 32 accepted", decode(bytes([0x81]) * 32 + b"\x00")[0] is not None)
try:
    decode(bytes([0x81]) * 33 + b"\x00")
    check("depth 33 rejected", False)
except DecodeError:
    check("depth 33 rejected", True)
# huge declared length must not allocate
try:
    decode(bytes.fromhex("5b7fffffffffffffff"))
    check("huge bstr length rejected", False)
except DecodeError:
    check("huge bstr length rejected", True)

# ---------- URI Table 1 ----------
ACCEPT = ["https://forum.example", "https://forum.example:1/", "https://forum.example:443/cases?open=1",
          "https://forum.example:65535/", "https://[2001:db8::1]/cases", "https://[v1.a]/cases", "https://forum.example/%2Fcase",
          "https://[V1.a]/cases"]  # not in Table 1: ABNF literal "v" is case-insensitive (author v3 control)
REJECT = ["HTTPS://forum.example/", "https://", "https://user@forum.example/", "https://forum.example:/",
          "https://forum.example:0/", "https://forum.example:00/", "https://forum.example:0443/", "https://forum.example:00001/",
          "https://forum.example:65536/", "https://forum.example/%2/", "https://forum.example/#part", "https://[:::]/",
          "https://[v1.]/", "https://[V1.]/", "https://[x1.a]/", "https://[fe80::1%25eth0]/", "https://forum.example/a[b]", "https://forum.example/?a=[b]"]
for u in ACCEPT:
    check("uri accept " + u, is_cbap1_uri(u))
for u in REJECT:
    check("uri reject " + u, not is_cbap1_uri(u))

# ---------- Ed25519: RFC 8032 test 1 and strictness ----------
seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
check("rfc8032 pubkey", ed.public_key(seed) == pub)
check("rfc8032 sign", ed.sign(seed, b"") == sig)
check("rfc8032 verify", ed.verify(pub, b"", sig) == (True, None))
S = int.from_bytes(sig[32:], "little")
check("S+L rejected (subcondition 3)", ed.verify(pub, b"", sig[:32] + (S + ed.L).to_bytes(32, "little"))[1] == 3)
# small-order point (order 8 / 4 / 2 etc.): encoding of (0,-1) is order 2
small = (ed.p - 1).to_bytes(32, "little")
check("small-order A rejected (subcondition 4)", ed.verify(small, b"", sig)[1] == 4)
check("small-order R rejected (subcondition 5)", ed.verify(pub, b"", small + sig[32:])[1] == 5)
check("non-canonical y>=p A rejected (subcondition 1)", ed.verify((ed.p + 1).to_bytes(32, "little"), b"", sig)[1] == 1)
# x=0 with sign bit 1: y=1 -> x=0 ; set bit 255
check("x=0 sign=1 rejected", ed.verify((1 | (1 << 255)).to_bytes(32, "little"), b"", sig)[1] == 1)
# cross-check against OpenSSL via 'cryptography' if present
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(SEEDS["issuer"])
    check("cross-check signature vs OpenSSL", k.sign(b"m") == ed.sign(SEEDS["issuer"], b"m"))
except ImportError:
    pass
# mixed-order A (A + small-order T): passes RFC decoding but must fail the subgroup check
A = ed.decode_point(pub)
T = ed.decode_point(small)
mixed = ed.encode_point(ed._add(A, T))
check("mixed-order A rejected (subcondition 4)", ed.verify(mixed, b"", sig)[1] == 4)

# ---------- verifier: positive ----------
expect("positive (open)", run(), None, binding="valid", filing_window_status="open", pre_execution_evidence="executor_attested")
expect("positive vt=0 not_open", run(vt=0), None, filing_window_status="not_open")
expect("positive vt=u64max closed", run(vt=2**64 - 1), None, filing_window_status="closed")
expect("positive: different executor kids for EV and ER",
       run({"er_signer": "executor2"}, trust=default_trust() + [{"role": "executor-role", "entry-kid": KIDS["executor2"].encode(), "key-value": cose_key(SEEDS["executor2"])}]),
       None)
expect("positive: zero-length action bytes", run({"action": b""}), None)
expect("positive: nonces all equal is not a failure", run({"terms_hook": lambda t: {**t, 16: bytes(16)}}), None)

# ---------- B1 / B2 ----------
for bad in ("5", -1, 2**64, 1.0, True, None):
    expect("B1 %r" % (bad,), run(vt=bad), "verification_time_invalid", binding="indeterminate")
expect("B1 before B2", run(vt="5", atp=None, trust="x"), "verification_time_invalid")
from cbap1.verify import ABSENT
expect("B2 ATP absent", run(atp=ABSENT), "local_input_invalid")
expect("B2 ATP 31 bytes", run(atp=ATP[:31]), "local_input_invalid")
expect("B2 trust not a sequence", run(trust={"a": 1}), "local_input_invalid")
expect("B2 empty trust is valid at B2 (fails later at B6)", run(trust=[]), "cpo_invalid")
t = default_trust(); t[0]["extra"] = 1
expect("B2 unknown member", run(trust=t), "local_input_invalid")
t = default_trust(); t[0]["forum-id-authorization"] = "https://x.example"
expect("B2 forum auth on non-forum role", run(trust=t), "local_input_invalid")
t = default_trust(); t[1]["forum-id-authorization"] = None
expect("B2 forum auth null is a present non-text value", run(trust=t), "local_input_invalid")
t = default_trust() + [{"role": "auditor-role", "entry-kid": b"x", "key-value": None}]
expect("B2 unknown role is valid", run(trust=t), None)
expect("B2 before bundle bytes are read", run(trust=[1], raw=b"\xff"), "local_input_invalid")

# ---------- B3 ----------
expect("B3 trailing byte", run(raw=build()[0] + b"\x00"), "outer_encoding_invalid")
expect("B3 tag 18 at outer boundary", run(raw=encode(Tag(18, 1))), "outer_encoding_invalid")
expect("B3 > MAX_BUNDLE_BYTES", run(raw=b"\x00" * (8388608 + 1)), "outer_encoding_invalid")
expect("B3 65 policy pairs (generic ceiling, not B5)", run({"pairs_hook": lambda p: p * 13}), "outer_encoding_invalid")

# ---------- B4 ----------
expect("B4 version 2", run({"bundle_version": 2}), "bundle_schema_invalid", notice_evidence="indeterminate")
expect("B4 unknown member", run({"bundle_hook": lambda b: {**b, 9: b""}}), "bundle_schema_invalid")
expect("B4 empty policy array", run({"pairs_hook": lambda p: []}), "bundle_schema_invalid")
expect("B4 31-byte digest", run({"pairs_hook": lambda p: [[p[0][0][:31], p[0][1]]] + p[1:]}), "bundle_schema_invalid")
expect("B4 member 2 is text", run({"bundle_hook": lambda b: {**b, 2: "x"}}), "bundle_schema_invalid")

# ---------- B5 ----------
expect("B5 6 pairs (CDDL-valid)", run({"pairs_hook": lambda p: sorted(p + [[sha(b"z"), b"z"]], key=lambda q: q[0])}), "policy_set_invalid", notice_evidence="not_claimed")
expect("B5 unsorted", run({"pairs_hook": lambda p: p[::-1]}), "policy_set_invalid")
expect("B5 duplicate", run({"pairs_hook": lambda p: [p[0], p[0]] + p[1:4]}), "policy_set_invalid")
expect("B5 digest inconsistent", run({"pairs_hook": lambda p: [[p[0][0], b"other"]] + p[1:]}), "policy_set_invalid")

# ---------- B6 (CPO) pipeline P01..P08 ----------
expect("B6 P01 trailing", run({"cpo_cose_hook": lambda c: c + b"\x00"}), "cpo_invalid", binding="indeterminate", declared_effect="indeterminate")
expect("B6 P01 missing tag", run({"cpo_cose_hook": lambda c: c[1:]}), "cpo_invalid")
expect("B6 P01 double tag", run({"cpo_cose_hook": lambda c: b"\xd2" + c}), "cpo_invalid")
expect("B6 P02 signature 63 bytes", run({"cpo_cose_hook": lambda c: encode(Tag(18, decode(c, True)[0].value[:3] + [decode(c, True)[0].value[3][:63]]))}), "cpo_invalid", binding="indeterminate")
expect("B6 P02 unprotected header", run({"cpo_cose_hook": lambda c: encode(Tag(18, [decode(c, True)[0].value[0], CMap([(5, b"x")])] + decode(c, True)[0].value[2:]))}), "cpo_invalid")
expect("B6 P03 alg -8", run({"cpo_cose_hook": lambda c: sign1(None, SEEDS["issuer"], KIDS["issuer"], protected=encode(CMap([(1, -8), (4, KIDS["issuer"].encode())])), payload_bytes=decode(c, True)[0].value[2])}), "cpo_invalid", binding="indeterminate")
expect("B6 P04 tag in payload", run({"cpo_cose_hook": lambda c: sign1(None, SEEDS["issuer"], KIDS["issuer"], payload_bytes=encode(Tag(1, 0)))}), "cpo_invalid")
expect("B6 P05 effect mode 1 (closed vocabulary)", run({"effect_mode": 1}), "cpo_invalid", declared_effect="indeterminate", binding="indeterminate")
expect("B6 P05 selection statements non-empty", run({"cpo_hook": lambda c: {**c, 5: [1]}}), "cpo_invalid")
expect("B6 P06 kid != signer key-id", run({"cpo_cose_hook": lambda c: sign1(None, SEEDS["issuer"], "other-kid", payload_bytes=decode(c, True)[0].value[2])}), "cpo_invalid", binding="indeterminate")
t = default_trust() + [default_trust()[0]]
expect("B6 P07 duplicate trust entry", run(trust=t), "cpo_invalid", binding="indeterminate")
t = default_trust(); t[0]["role"] = "forum-role"; t[0]["forum-id-authorization"] = "x"
expect("B6 P07 same kid wrong role", run(trust=t), "cpo_invalid")
t = default_trust(); t[0]["key-value"] = {1: 1, -1: 6, -2: b"\x00" * 31}
expect("B6 P07 x is 31 bytes", run(trust=t), "cpo_invalid", binding="indeterminate")
t = default_trust(); t[0]["key-value"] = {1: 1, -1: 6, -2: cose_key(SEEDS["issuer"])[-2], 3: -8}
expect("B6 P07 alg -8 in COSE_Key", run(trust=t), "cpo_invalid")
t = default_trust(); t[0]["key-value"] = {1: 1, -1: 6, -2: cose_key(SEEDS["issuer"])[-2], 2: b"ignored", 4: [99]}
expect("B6 P07 COSE_Key kid/key_ops ignored", run(trust=t), None)
expect("B6 P08 wrong signer key", run({"cpo_seed": SEEDS["forum"]}), "cpo_invalid", binding="invalid", access_binding="invalid")
expect("B6 P08 flipped signature bit", run({"cpo_cose_hook": lambda c: c[:-1] + bytes([c[-1] ^ 1])}), "cpo_invalid", binding="invalid", access_binding="invalid")

# ---------- B7..B10 ----------
expect("B7 acceptance bad signature", run({"ea_cose_hook": lambda c: c[:-1] + bytes([c[-1] ^ 1])}), "forum_acceptance_invalid", forum_acknowledgement="invalid", declared_effect="none")
expect("B8 authorization bad signature", run({"aa_cose_hook": lambda c: c[:-1] + bytes([c[-1] ^ 1])}), "authorization_invalid", binding="invalid")
expect("B9 executor verification decision 2", run({"ev_hook": lambda e: {**e, 7: 2}}), "executor_verification_invalid", pre_execution_evidence="invalid")
expect("B10 execution record disposition 0", run({"er_hook": lambda e: {**e, 7: 0}}), "execution_record_invalid", pre_execution_evidence="invalid")
expect("B10 ER signer not in trust", run({"er_signer": "executor2"}), "execution_record_invalid")

# ---------- B11..B22 ----------
expect("B11", run({"aa_cpo_digest": b"\x00" * 32}), "cpo_binding_mismatch", binding="invalid")
expect("B12", run({"cpo_ea_ref": b"\x00" * 32}), "acceptance_binding_mismatch", forum_acknowledgement="invalid")
expect("B13 terms", run({"terms_action_digest": b"\x00" * 32}), "action_digest_mismatch", binding="invalid", pre_execution_evidence="indeterminate")
expect("B13 AA", run({"aa_action_digest": b"\x00" * 32}), "action_digest_mismatch", binding="invalid")
expect("B13 EV", run({"ev_action_digest": b"\x00" * 32}), "action_digest_mismatch", pre_execution_evidence="invalid", binding="indeterminate")
expect("B13 ER", run({"er_action_digest": b"\x00" * 32}), "action_digest_mismatch", pre_execution_evidence="invalid")
expect("B14 ABP", run({"abp": b"\x00" * 32}), "profile_binding_mismatch", binding="indeterminate", discoverability="indeterminate")
expect("B14 ATP", run(atp=b"\x01" * 32), "profile_binding_mismatch", binding="indeterminate")
expect("B14 signer vs terms issuer", run({"terms_issuer_kid": "someone-else"}), "profile_binding_mismatch", binding="invalid", access_binding="invalid")
expect("B14 validity order", run({"not_before": 3000, "not_after": 2000, "aa_nb": 3000}), "profile_binding_mismatch", binding="indeterminate")
expect("B14 zero duration", run({"duration": 0}), "profile_binding_mismatch", access_binding="indeterminate")
expect("B14 forum-id not https", run({"forum_id": "http://forum.example/"}), "profile_binding_mismatch", access_binding="indeterminate")
expect("B14 discovery uri", run({"discovery_uri": "https://x.example/#f"}), "profile_binding_mismatch", access_binding="invalid")
expect("B14 forum key-id 65 bytes", run({"terms_forum_kid": "k" * 65}), "profile_binding_mismatch")
expect("B14 forum key-id empty", run({"terms_forum_kid": ""}), "profile_binding_mismatch")
expect("B14 missing referenced policy", run({"pairs_hook": lambda p: p[1:]}), "profile_binding_mismatch", discoverability="incomplete")
# extra unreferenced: needs a 6th pair -> would hit B5; so replace one referenced with unreferenced
expect("B14 unreferenced policy", run({"standing_uri": "https://policy.example/standing", "terms_hook": lambda t: {**t, 8: [t[8][0], t[9][1]]}}), "profile_binding_mismatch", discoverability="complete")
expect("B15 auth id", run({"aa_auth_id": b"\x01" * 16}), "authorization_projection_mismatch", binding="invalid", selection_provenance="indeterminate")
expect("B15 not-after", run({"aa_na": 1999}), "authorization_projection_mismatch", binding="invalid")
expect("B16 forum terms digest", run({"forum_terms_digest": b"\x00" * 32}), "forum_terms_mismatch", forum_acknowledgement="invalid_scope", binding="valid")
expect("B16 acceptance signer vs terms forum kid", run({"terms_forum_kid": "forum-key-2"}), "forum_terms_mismatch", forum_acknowledgement="invalid")
t = default_trust(); del t[1]["forum-id-authorization"]
expect("B16 forum auth absent is not a wildcard", run(trust=t), "forum_terms_mismatch", forum_acknowledgement="invalid")
t = default_trust(); t[1]["forum-id-authorization"] = "https://forum.example/CBAP"
expect("B16 forum auth case differs", run(trust=t), "forum_terms_mismatch", forum_acknowledgement="invalid")
expect("B17", run({"er_auth_digest": b"\x00" * 32}), "authorization_digest_mismatch", pre_execution_evidence="invalid")
expect("B18 auth id", run({"ev_auth_id": b"\x02" * 16}), "executor_verification_mismatch", pre_execution_evidence="invalid")
expect("B18 cpo digest", run({"ev_cpo_digest": b"\x00" * 32}), "executor_verification_mismatch", pre_execution_evidence="invalid")
expect("B19 ev digest", run({"er_ev_digest": b"\x00" * 32}), "execution_record_mismatch", pre_execution_evidence="invalid")
expect("B19 auth id", run({"er_auth_id": b"\x02" * 16}), "execution_record_mismatch", pre_execution_evidence="invalid")
expect("B20 executed before verified", run({"verified_at": 1300}), "executor_ordering_invalid", pre_execution_evidence="invalid")
expect("B20 executed after not-after", run({"executed_at": 2001}), "executor_ordering_invalid")
expect("B20 equalities allowed", run({"verified_at": 1000, "executed_at": 1000, "issued_at": 900}), None)
expect("B21 overflow", run({"duration": 2**64 - 1, "available_until": 0, "expires_at": 0, "valid_until": 0}), "filing_deadline_overflow", pre_execution_evidence="executor_attested")
expect("B21 boundary: deadline exactly u64max is fine",
       run({"duration": 2**64 - 1 - 1200, "available_until": 2**64 - 1, "expires_at": 2**64 - 1, "valid_until": 2**64 - 1}), None)
expect("B22 signed-at after not-before", run({"signed_at": 1001}), "filing_horizon_invalid", forum_acknowledgement="invalid_scope", access_binding="indeterminate")
expect("B22 valid-until < deadline", run({"valid_until": 87599}), "filing_horizon_invalid", forum_acknowledgement="invalid_scope")
expect("B22 valid-until == deadline ok", run({"valid_until": 87600}), None)
expect("B22 CPO issued-at after verified-at", run({"issued_at": 1101}), "filing_horizon_invalid", forum_acknowledgement="indeterminate")
expect("B22 access horizon", run({"available_until": 87599}), "filing_horizon_invalid", access_binding="invalid", forum_acknowledgement="indeterminate")
expect("B22 one of two access methods suffices",
       run({"access": [[3, "https://a.example/", 1], [3, "https://b.example/", 87600]]}), None)


# --- added after mutant run 1 (six survivors) ---
expect("B17 EV auth digest", run({"ev_auth_digest": b"\x00" * 32}), "authorization_digest_mismatch", pre_execution_evidence="invalid")
expect("window: vt == executed-at is open", run(vt=1200), None, filing_window_status="open")
expect("window: vt == executed-at - 1 is not_open", run(vt=1199), None, filing_window_status="not_open")
expect("window: vt == deadline - 1 is open", run(vt=87599), None, filing_window_status="open")
expect("window: vt == deadline is closed", run(vt=87600), None, filing_window_status="closed")
t = default_trust() + [{"role": "issuer-role", "entry-kid": b"other-kid", "key-value": cose_key(SEEDS["issuer"])}]
r6 = run({"cpo_cose_hook": lambda c: sign1(None, SEEDS["issuer"], "other-kid", payload_bytes=decode(c, True)[0].value[2])}, trust=t)
expect("B6 P06 kid resolvable but != payload signer key-id", r6, "cpo_invalid")
check("B6 P06 diagnostic is P06", (r6.detail or "").startswith("P06"), r6.detail)
r1 = run({"cpo_cose_hook": lambda c: b"\xd2" + c})
check("B6 nested tag 18 fails at P01, before shape", (r1.detail or "").startswith("P01"), r1.detail)

print("passed %d, failed %d" % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
