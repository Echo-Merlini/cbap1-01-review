"""Producer for CBAP-1 test bundles (Section 5.4 construction order).

build(**over) lets a test change any field and still sign correctly, so a mutation
reaches the boundary it is aimed at instead of failing earlier.
"""
import hashlib

from .dcbor import CMap, Tag, encode
from . import ed25519_strict as ed
from .verify import H, EXPECTED_ABP


def sha256(b):
    return hashlib.sha256(b).digest()


SEEDS = {"issuer": bytes([1]) * 32, "forum": bytes([2]) * 32, "executor": bytes([3]) * 32, "executor2": bytes([4]) * 32}
KIDS = {"issuer": "issuer-key-1", "forum": "forum-key-1", "executor": "executor-key-1", "executor2": "executor-key-2"}
FORUM_ID = "https://forum.example/cbap"
ATP = sha256(b"example authorization trust profile")


def cose_key(seed):
    return {1: 1, -1: 6, -2: ed.public_key(seed), 3: -19}


def default_trust():
    return [
        {"role": "issuer-role", "entry-kid": KIDS["issuer"].encode(), "key-value": cose_key(SEEDS["issuer"])},
        {"role": "forum-role", "entry-kid": KIDS["forum"].encode(), "key-value": cose_key(SEEDS["forum"]),
         "forum-id-authorization": FORUM_ID},
        {"role": "executor-role", "entry-kid": KIDS["executor"].encode(), "key-value": cose_key(SEEDS["executor"])},
    ]


def sign1(payload_map, seed, kid, protected=None, unprotected=None, payload_bytes=None, tamper_sig=None):
    prot = protected if protected is not None else encode(CMap([(1, -19), (4, kid.encode())]))
    pl = payload_bytes if payload_bytes is not None else encode(payload_map)
    sig = ed.sign(seed, encode(["Signature1", prot, b"", pl]))
    if tamper_sig:
        sig = tamper_sig(sig)
    return encode(Tag(18, [prot, unprotected if unprotected is not None else CMap([]), pl, sig]))


def build(over=None):
    """over: dict of hook name -> value/callable. Returns (bundle_bytes, parts)."""
    o = over or {}
    g = lambda k, dflt: o.get(k, dflt)

    action = g("action", b'{"op":"transfer","amount":10}')
    policies = g("policies", {
        "standing": b"standing policy v1", "procedure": b"procedure v1", "selection": b"selection policy v1",
        "receipt": b"submission receipt profile v1", "withdrawal": b"withdrawal policy v1",
    })
    pd = {k: sha256(v) for k, v in policies.items()}
    nb, na = g("not_before", 1000), g("not_after", 2000)
    verified_at, executed_at = g("verified_at", 1100), g("executed_at", 1200)
    duration = g("duration", 86400)
    deadline = executed_at + duration
    auth_id = g("auth_id", bytes(range(16)))
    action_digest = sha256(action)

    terms = {
        1: auth_id, 2: g("abp", EXPECTED_ABP), 3: g("atp_in_terms", ATP), 4: g("terms_issuer_kid", KIDS["issuer"]),
        5: [nb, na], 6: g("terms_action_digest", action_digest),
        7: [g("forum_id", FORUM_ID), g("submission_endpoint", "https://forum.example/submit"), g("terms_forum_kid", KIDS["forum"])],
        8: [g("standing_uri", "https://policy.example/standing"), pd["standing"]],
        9: ["https://policy.example/procedure", pd["procedure"]],
        10: [1, duration], 11: [g("effect_mode", 0)],
        12: ["https://policy.example/selection", pd["selection"]],
        13: g("access", [[3, g("discovery_uri", "https://transparency.example/log"), g("available_until", deadline + 10)]]),
        14: g("issued_at", 900), 15: g("expires_at", deadline + 100), 16: bytes([9]) * 16,
    }
    terms = g("terms_hook", lambda t: t)(terms)
    forum_terms = [terms[i] for i in range(1, 11)]
    ea = {1: 1, 2: 2, 3: g("forum_terms_digest", H("agent-contestation-forum-terms-v1", forum_terms)),
          4: g("valid_from", 950), 5: g("valid_until", deadline + 50),
          6: ["https://forum.example/receipt-profile", pd["receipt"]], 7: ["https://forum.example/withdrawal", pd["withdrawal"]],
          8: g("signed_at", 960), 9: g("ea_signer_kid", KIDS["forum"])}
    ea = g("ea_hook", lambda x: x)(ea)
    ea_cose = g("ea_cose_hook", lambda x: x)(sign1(ea, SEEDS["forum"], g("ea_sign_kid", ea[9]) if isinstance(ea.get(9), str) else KIDS["forum"]))

    cpo = {1: 1, 2: g("cpo_type", 1), 3: terms, 4: [0, g("cpo_ea_ref", sha256(ea_cose))], 5: [], 6: g("cpo_signer_kid", KIDS["issuer"])}
    cpo = g("cpo_hook", lambda x: x)(cpo)
    cpo_cose = g("cpo_cose_hook", lambda x: x)(sign1(cpo, g("cpo_seed", SEEDS["issuer"]), cpo[6] if isinstance(cpo.get(6), str) else KIDS["issuer"]))

    aa = {1: 1, 2: 3, 3: g("aa_auth_id", auth_id), 4: g("aa_issuer_kid", KIDS["issuer"]), 5: "agent-7",
          6: g("aa_action_digest", action_digest), 7: g("aa_nb", nb), 8: g("aa_na", na),
          9: g("aa_cpo_digest", sha256(cpo_cose)), 10: bytes([8]) * 16}
    aa = g("aa_hook", lambda x: x)(aa)
    aa_cose = g("aa_cose_hook", lambda x: x)(sign1(aa, SEEDS["issuer"], aa[4]))

    ev_signer = g("ev_signer", "executor")
    ev = {1: 1, 2: 4, 3: g("ev_auth_digest", sha256(aa_cose)), 4: g("ev_auth_id", auth_id),
          5: g("ev_action_digest", action_digest), 6: g("ev_cpo_digest", sha256(cpo_cose)), 7: 1,
          8: verified_at, 9: bytes([7]) * 16, 10: KIDS[ev_signer]}
    ev = g("ev_hook", lambda x: x)(ev)
    ev_cose = g("ev_cose_hook", lambda x: x)(sign1(ev, SEEDS[ev_signer], KIDS[ev_signer]))

    er_signer = g("er_signer", "executor")
    er = {1: 1, 2: 5, 3: g("er_auth_digest", sha256(aa_cose)), 4: g("er_ev_digest", sha256(ev_cose)),
          5: g("er_auth_id", auth_id), 6: g("er_action_digest", action_digest), 7: 1, 8: executed_at,
          9: bytes([6]) * 16, 10: KIDS[er_signer]}
    er = g("er_hook", lambda x: x)(er)
    er_cose = g("er_cose_hook", lambda x: x)(sign1(er, SEEDS[er_signer], KIDS[er_signer]))

    pairs = sorted([[pd[k], policies[k]] for k in policies], key=lambda p: p[0])
    pairs = g("pairs_hook", lambda x: x)(pairs)
    bundle = {1: g("bundle_version", 1), 2: cpo_cose, 3: ea_cose, 4: aa_cose, 5: ev_cose, 6: er_cose, 7: action, 8: pairs}
    bundle = g("bundle_hook", lambda x: x)(bundle)
    raw = g("raw_hook", lambda x: x)(encode(bundle))
    return raw, {"deadline": deadline, "executed_at": executed_at}
