"""CBAP-1 verifier, B1..B22 (draft-pinto-cbap-1-01, Sections 5-7), written from the text alone.

Every place where the text left a choice is marked READING: and listed in FINDINGS.md.
"""
import hashlib

from .dcbor import CMap, Tag, DecodeError, decode, encode, is_uint, MAX_BUNDLE_BYTES, MAX_POLICY_PAIRS, U64_MAX
from .uri import is_cbap1_uri
from . import ed25519_strict

ABSENT = object()  # Section 5.5: absence differs from null


def sha256(b):
    return hashlib.sha256(b).digest()


def H(domain, value):
    return sha256(encode([domain, value]))


EXPECTED_ABP = H("cbap1-authorization-binding-profile-v1", 1)

REASONS = [
    None,
    "verification_time_invalid",
    "local_input_invalid",
    "outer_encoding_invalid",
    "bundle_schema_invalid",
    "policy_set_invalid",
    "cpo_invalid",
    "forum_acceptance_invalid",
    "authorization_invalid",
    "executor_verification_invalid",
    "execution_record_invalid",
    "cpo_binding_mismatch",
    "acceptance_binding_mismatch",
    "action_digest_mismatch",
    "profile_binding_mismatch",
    "authorization_projection_mismatch",
    "forum_terms_mismatch",
    "authorization_digest_mismatch",
    "executor_verification_mismatch",
    "execution_record_mismatch",
    "executor_ordering_invalid",
    "filing_deadline_overflow",
    "filing_horizon_invalid",
]

INITIAL = {
    "binding": "indeterminate",
    "pre_execution_evidence": "indeterminate",
    "discoverability": "indeterminate",
    "forum_acknowledgement": "indeterminate",
    "forum_operational_status": "not_checked",
    "selection_provenance": "indeterminate",
    "access_binding": "indeterminate",
    "notice_evidence": "indeterminate",
    "retrievability": "not_checked",
    "filing_window_status": "indeterminate",
    "policy_freshness": "indeterminate",
    "declared_effect": "indeterminate",
    "effect_acceptance": "indeterminate",
    "effect_trigger": "indeterminate",
    "effect_ordering": "indeterminate",
    "effect_application": "indeterminate",
}


class Fail(Exception):
    def __init__(self, boundary, detail, sets=None):
        self.boundary, self.detail, self.sets = boundary, detail, sets or {}


class Result:
    def __init__(self):
        self.f = dict(INITIAL)
        self.done = set()
        self.reasons = []
        self.detail = None  # operator diagnostic only, never in reasons

    def set(self, **kw):
        for k, v in kw.items():
            # Section 6: each semantic field transitions at most once
            if k in self.done:
                raise AssertionError("field %s transitioned twice (%s -> %s)" % (k, self.f[k], v))
            self.done.add(k)
            self.f[k] = v

    def as_dict(self):
        out = dict(self.f)
        out["reasons"] = list(self.reasons)
        return out


# ---------- closed schemas (P05) ----------
def _u(x):
    return is_uint(x)


def _digest(x):
    return type(x) is bytes and len(x) == 32


def _id16(x):
    return type(x) is bytes and len(x) == 16


def _tstr(x):
    return type(x) is str


def _fixed(n):
    return lambda x: type(x) is int and x == n


def _arr(*elems):
    return lambda x: type(x) is list and len(x) == len(elems) and all(e(v) for e, v in zip(elems, x))


_policy_ref = _arr(_tstr, _digest)
_validity = _arr(_u, _u)
_forum = _arr(_tstr, _tstr, _tstr)
_filing = _arr(_fixed(1), _u)
_effect = _arr(_fixed(0))
_access = _arr(_fixed(3), _tstr, _u)


def _access_list(x):
    return type(x) is list and len(x) >= 1 and all(_access(e) for e in x)


def _empty_list(x):
    return type(x) is list and len(x) == 0


def closed_map(x, spec):
    """spec: {label: predicate}. Members evaluated in ascending numeric label order."""
    if not isinstance(x, CMap):
        return False, "not a map"
    got = {}
    for k, v in x.items:
        if not is_uint(k) or k not in spec:
            return False, "unknown member %r" % (k,)
        got[k] = v
    for label in sorted(spec):
        if label not in got:
            return False, "missing member %d" % label
        if not spec[label](got[label]):
            return False, "member %d fails schema" % label
    return True, got


TERMS = {
    1: _id16, 2: _digest, 3: _digest, 4: _tstr, 5: _validity, 6: _digest, 7: _forum, 8: _policy_ref,
    9: _policy_ref, 10: _filing, 11: _effect, 12: _policy_ref, 13: _access_list, 14: _u, 15: _u, 16: _id16,
}


def _terms(x):
    return closed_map(x, TERMS)[0]


SCHEMAS = {
    "cpo": ({1: _fixed(1), 2: _fixed(1), 3: _terms, 4: _arr(_fixed(0), _digest), 5: _empty_list, 6: _tstr}, 6),
    "acceptance": ({1: _fixed(1), 2: _fixed(2), 3: _digest, 4: _u, 5: _u, 6: _policy_ref, 7: _policy_ref, 8: _u, 9: _tstr}, 9),
    "authorization": ({1: _fixed(1), 2: _fixed(3), 3: _id16, 4: _tstr, 5: _tstr, 6: _digest, 7: _u, 8: _u, 9: _digest, 10: _id16}, 4),
    "executor_verification": ({1: _fixed(1), 2: _fixed(4), 3: _digest, 4: _id16, 5: _digest, 6: _digest, 7: _fixed(1), 8: _u, 9: _id16, 10: _tstr}, 10),
    "execution_record": ({1: _fixed(1), 2: _fixed(5), 3: _digest, 4: _digest, 5: _id16, 6: _digest, 7: _fixed(1), 8: _u, 9: _id16, 10: _tstr}, 10),
}


def _cmap_get(m, k):
    for kk, v in m.items:
        if type(kk) is int and kk == k:
            return v, True
    return None, False


def resolve_trust(trust, role, kid):
    """P07. Count exact role + entry-kid matches first, then COSE_Key structural checks."""
    matches = [e for e in trust if e.get("role") == role and type(e.get("entry-kid")) is bytes and e["entry-kid"] == kid]
    if len(matches) != 1:
        return None, "trust resolution: %d matches" % len(matches)
    entry = matches[0]
    kv = entry["key-value"]
    # READING: key-value is an abstract map; accept a CMap or a dict with int labels.
    if isinstance(kv, dict):
        kv = CMap(kv.items())
    if not isinstance(kv, CMap):
        return None, "key-value not a map"
    kty, h1 = _cmap_get(kv, 1)
    crv, h2 = _cmap_get(kv, -1)
    x, h3 = _cmap_get(kv, -2)
    alg, h4 = _cmap_get(kv, 3)
    if not (h1 and type(kty) is int and kty == 1):
        return None, "kty"
    if not (h2 and type(crv) is int and crv == 6):
        return None, "crv"
    if not (h3 and type(x) is bytes and len(x) == 32):
        return None, "x"
    if h4 and not (type(alg) is int and alg == -19):
        return None, "alg"
    return (entry, x), None


def sig_structure(protected, payload):
    return encode(["Signature1", protected, b"", payload])


def signed_object(raw, kind, role, trust, boundary):
    """P01..P08 for one signed object. Returns (payload_fields, entry)."""
    # P01: exactly one item, exactly one tag (outermost 18), deterministic, ceilings
    try:
        item, tags = decode(raw, allow_tags=True)
    except DecodeError as e:
        raise Fail(boundary, "P01 " + str(e))
    if not (isinstance(item, Tag) and item.number == 18 and tags == [18]):
        raise Fail(boundary, "P01 tag rule")
    # P02: tagged COSE_Sign1 shape
    body = item.value
    if not (type(body) is list and len(body) == 4):
        raise Fail(boundary, "P02 shape")
    prot, unprot, payload, sig = body
    if not (type(prot) is bytes and isinstance(unprot, CMap) and type(payload) is bytes and type(sig) is bytes):
        raise Fail(boundary, "P02 member types")
    if unprot.items:
        raise Fail(boundary, "P02 unprotected not empty")
    if len(sig) != 64:
        raise Fail(boundary, "P02 signature length")
    # P03: protected header
    try:
        ph, _ = decode(prot)
    except DecodeError as e:
        raise Fail(boundary, "P03 " + str(e))
    ok = isinstance(ph, CMap) and len(ph.items) == 2
    alg, ha = _cmap_get(ph, 1) if ok else (None, False)
    kid, hk = _cmap_get(ph, 4) if ok else (None, False)
    if not (ok and ha and hk and type(alg) is int and alg == -19 and type(kid) is bytes and 1 <= len(kid) <= 64):
        raise Fail(boundary, "P03 protected header")
    # P04: payload
    try:
        pl, _ = decode(payload)
    except DecodeError as e:
        raise Fail(boundary, "P04 " + str(e))
    # P05: closed schema
    spec, signer_label = SCHEMAS[kind]
    ok, got = closed_map(pl, spec)
    if not ok:
        raise Fail(boundary, "P05 " + got)
    # P06: kid == UTF-8 of signer key-id
    if kid != got[signer_label].encode("utf-8"):
        raise Fail(boundary, "P06 kid mismatch")
    # P07
    res, why = resolve_trust(trust, role, kid)
    if res is None:
        raise Fail(boundary, "P07 " + why)
    entry, x = res
    # P08
    ok, sub = ed25519_strict.verify(x, sig_structure(prot, payload), sig)
    if not ok:
        raise Fail(boundary, "P08 signature subcondition %d" % sub, sets={"__signature__": True})
    return got, entry


SIGNATURE_FAIL_SETS = {6: {"binding": "invalid", "access_binding": "invalid"}}
ANY_FAIL_SETS = {
    7: {"forum_acknowledgement": "invalid"},
    8: {"binding": "invalid"},
    9: {"pre_execution_evidence": "invalid"},
    10: {"pre_execution_evidence": "invalid"},
}


def verify(bundle_bytes, verification_time, atp=ABSENT, trust=ABSENT):
    r = Result()
    try:
        _run(r, bundle_bytes, verification_time, atp, trust)
    except Fail as f:
        sets = dict(f.sets)
        sig = sets.pop("__signature__", False)
        if f.boundary in ANY_FAIL_SETS:
            sets.update(ANY_FAIL_SETS[f.boundary])
        if f.boundary == 6 and sig:
            sets.update(SIGNATURE_FAIL_SETS[6])
        r.set(**sets)
        r.reasons = [REASONS[f.boundary]]
        r.detail = f.detail
    return r


def _run(r, raw, vt, atp, trust):
    # B1
    if not (type(vt) is int and 0 <= vt <= U64_MAX):
        raise Fail(1, "verification time")
    # B2
    if atp is ABSENT or type(atp) is not bytes or len(atp) != 32:
        raise Fail(2, "ATP")
    if trust is ABSENT or not isinstance(trust, (list, tuple)):
        raise Fail(2, "trust sequence")
    for i, e in enumerate(trust):
        if not isinstance(e, dict):
            raise Fail(2, "entry %d not a map" % i)
        if any(not (type(k) is str and k in ("role", "entry-kid", "key-value", "forum-id-authorization")) for k in e):
            raise Fail(2, "entry %d unknown member" % i)
        if "role" not in e or type(e["role"]) is not str:
            raise Fail(2, "entry %d role" % i)
        if "entry-kid" not in e or type(e["entry-kid"]) is not bytes:
            raise Fail(2, "entry %d entry-kid" % i)
        if "key-value" not in e:
            raise Fail(2, "entry %d key-value" % i)
        if "forum-id-authorization" in e:
            if e["role"] != "forum-role" or type(e["forum-id-authorization"]) is not str:
                raise Fail(2, "entry %d forum-id-authorization" % i)
    # B3
    if len(raw) > MAX_BUNDLE_BYTES:
        raise Fail(3, "bundle too large")
    try:
        outer, _ = decode(raw)
    except DecodeError as e:
        raise Fail(3, str(e))
    # B4
    bspec = {1: _fixed(1), 2: lambda x: type(x) is bytes, 3: lambda x: type(x) is bytes, 4: lambda x: type(x) is bytes,
             5: lambda x: type(x) is bytes, 6: lambda x: type(x) is bytes, 7: lambda x: type(x) is bytes,
             8: lambda x: type(x) is list and len(x) >= 1 and all(_arr(_digest, lambda b: type(b) is bytes)(p) for p in x)}
    ok, b = closed_map(outer, bspec)
    if not ok:
        raise Fail(4, b)
    r.set(notice_evidence="not_claimed")
    # B5
    pairs = b[8]
    if len(pairs) > MAX_POLICY_PAIRS:
        raise Fail(5, "too many policy pairs")
    digs = [pp[0] for pp in pairs]
    if any(digs[i] > digs[i + 1] for i in range(len(digs) - 1)) or len(set(digs)) != len(digs) or any(
        sha256(pp[1]) != pp[0] for pp in pairs
    ):
        raise Fail(5, "order / uniqueness / digest integrity")
    # B6..B10
    cpo, _ = signed_object(b[2], "cpo", "issuer-role", trust, 6)
    r.set(declared_effect="none", effect_acceptance="not_required", effect_trigger="not_applicable",
          effect_ordering="not_applicable", effect_application="not_applicable")
    ea, forum_entry = signed_object(b[3], "acceptance", "forum-role", trust, 7)
    aa, _ = signed_object(b[4], "authorization", "issuer-role", trust, 8)
    ev, _ = signed_object(b[5], "executor_verification", "executor-role", trust, 9)
    er, _ = signed_object(b[6], "execution_record", "executor-role", trust, 10)
    terms = dict(cpo[3].items)
    # B11
    cpo_digest = sha256(b[2])
    if cpo_digest != aa[9]:
        raise Fail(11, "cpo digest", {"binding": "invalid"})
    # B12
    if sha256(b[3]) != cpo[4][1]:
        raise Fail(12, "acceptance digest", {"forum_acknowledgement": "invalid"})
    # B13
    ad = sha256(b[7])
    for val, field in ((terms[6], "binding"), (aa[6], "binding"), (ev[5], "pre_execution_evidence"), (er[6], "pre_execution_evidence")):
        if ad != val:
            raise Fail(13, "action digest", {field: "invalid"})
    # B14
    if terms[2] != EXPECTED_ABP:
        raise Fail(14, "ABP")
    if terms[3] != atp:
        raise Fail(14, "ATP")
    if cpo[6] != terms[4]:
        raise Fail(14, "CPO signer key-id vs terms issuer", {"binding": "invalid", "access_binding": "invalid"})
    if not terms[5][0] <= terms[5][1]:
        raise Fail(14, "validity order")
    if not 1 <= terms[10][1] <= U64_MAX:
        raise Fail(14, "filing duration")
    for u in (terms[7][0], terms[7][1], terms[8][0], terms[9][0], terms[12][0]):
        if not is_cbap1_uri(u):
            raise Fail(14, "uri " + u)
    for acc in terms[13]:
        if not is_cbap1_uri(acc[1]):
            raise Fail(14, "discovery uri", {"access_binding": "invalid"})
    for u in (ea[6][0], ea[7][0]):
        if not is_cbap1_uri(u):
            raise Fail(14, "acceptance uri " + u)
    if not 1 <= len(terms[7][2].encode("utf-8")) <= 64:
        raise Fail(14, "forum key-id length")
    referenced = {terms[8][1], terms[9][1], terms[12][1], ea[6][1], ea[7][1]}
    present = set(digs)
    if not referenced <= present:
        raise Fail(14, "missing referenced policy", {"discoverability": "incomplete"})
    if not present <= referenced:
        raise Fail(14, "unreferenced policy", {"discoverability": "complete"})
    r.set(discoverability="complete")
    # B15
    if not (aa[3] == terms[1] and aa[4] == terms[4] and aa[7] == terms[5][0] and aa[8] == terms[5][1]):
        raise Fail(15, "projection", {"binding": "invalid"})
    r.set(selection_provenance="unilateral", binding="valid")
    # B16
    forum_terms = [terms[i] for i in range(1, 11)]
    if H("agent-contestation-forum-terms-v1", forum_terms) != ea[3]:
        raise Fail(16, "forum terms digest", {"forum_acknowledgement": "invalid_scope"})
    if ea[9] != terms[7][2]:
        raise Fail(16, "acceptance signer key-id", {"forum_acknowledgement": "invalid"})
    fa = forum_entry.get("forum-id-authorization", ABSENT)
    if fa is ABSENT or type(fa) is not str or fa.encode("utf-8") != terms[7][0].encode("utf-8"):
        raise Fail(16, "forum-id authorization", {"forum_acknowledgement": "invalid"})
    # B17
    auth_digest = sha256(b[4])
    if not (ev[3] == auth_digest and er[3] == auth_digest):
        raise Fail(17, "authorization digest", {"pre_execution_evidence": "invalid"})
    # B18
    if not (ev[4] == terms[1] and ev[6] == cpo_digest):
        raise Fail(18, "executor verification", {"pre_execution_evidence": "invalid"})
    # B19
    if not (er[4] == sha256(b[5]) and er[5] == terms[1]):
        raise Fail(19, "execution record", {"pre_execution_evidence": "invalid"})
    # B20
    nb, na = terms[5]
    if not (nb <= ev[8] <= er[8] <= na):
        raise Fail(20, "ordering", {"pre_execution_evidence": "invalid"})
    r.set(pre_execution_evidence="executor_attested")
    # B21
    deadline = er[8] + terms[10][1]
    if deadline > U64_MAX:
        raise Fail(21, "overflow")
    # B22
    if not (ea[8] <= nb and ea[4] <= nb and ea[5] >= deadline):
        raise Fail(22, "acceptance horizon", {"forum_acknowledgement": "invalid_scope"})
    if not (terms[14] <= ev[8] and terms[15] >= deadline):
        raise Fail(22, "CPO horizon")
    if not any(acc[2] >= deadline for acc in terms[13]):
        raise Fail(22, "access horizon", {"access_binding": "invalid"})
    if vt < er[8]:
        status = "not_open"
    elif vt < deadline:
        status = "open"
    else:
        status = "closed"
    r.set(forum_acknowledgement="valid_exact", access_binding="valid", filing_window_status=status)
