"""Run the author's cbap1-01-negative-v1 corpus against our blind verifier.

Usage: python3 -I tests/run_author_vectors.py <corpus_dir>
Reads the corpus as data only. Checks each input digest before use.
"""
import glob, hashlib, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cbap1.verify import verify, ABSENT
from cbap1.dcbor import CMap


class Dup(Exception):
    pass


def conv(v, as_entry=False):
    k = v["kind"]
    if k == "bstr":
        return bytes.fromhex(v["hex"])
    if k == "tstr":
        return v["text"]
    if k == "integer":
        return int(v["decimal"])
    if k == "bool":
        assert type(v["value"]) is bool
        return v["value"]
    if k == "null":
        return None
    if k == "sequence":
        return [conv(i) for i in v["items"]]
    if k == "map":
        pairs = [(conv(e["key"]), conv(e["value"])) for e in v["entries"]]
        if as_entry:
            seen = [(type(a), a) for a, _ in pairs]
            if len(set(seen)) != len(seen):
                raise Dup("duplicate key in a trust-entry map")
            return dict(pairs)
        return CMap(pairs)
    raise ValueError("unknown kind " + k)


def context(ctx):
    vt = conv(ctx["verification_time"]) if "verification_time" in ctx else ABSENT
    atp = conv(ctx["authorization_trust_profile_id"]) if "authorization_trust_profile_id" in ctx else ABSENT
    trust = ABSENT
    if "trust_set" in ctx:
        ts = ctx["trust_set"]
        if ts["kind"] == "sequence":
            trust = [conv(i, as_entry=(i["kind"] == "map")) for i in ts["items"]]
        else:
            trust = conv(ts)
    return vt, atp, trust


def main(d):
    sha = lambda b: hashlib.sha256(b).hexdigest()
    ok, bad = 0, []
    for mf in sorted(glob.glob(os.path.join(d, "manifests", "*.json"))):
        m = json.load(open(mf, "rb"))
        base = os.path.dirname(mf)
        art = open(os.path.normpath(os.path.join(base, m["artifact"])), "rb").read()
        ctxb = open(os.path.normpath(os.path.join(base, m["verification_context"])), "rb").read()
        assert sha(art) == m["sha256"] and sha(ctxb) == m["verification_context_sha256"], m["vector_id"]
        vt, atp, trust = context(json.loads(ctxb))
        if vt is ABSENT:
            vt = None  # absent verification time: B1 type failure
        r = verify(art, vt, atp, trust).as_dict()
        if r == m["expected_result"]:
            ok += 1
        else:
            diff = {k: (r.get(k), m["expected_result"].get(k)) for k in m["expected_result"] if r.get(k) != m["expected_result"].get(k)}
            bad.append((m["vector_id"], m.get("target_surface"), diff))
    for vid, surf, diff in bad:
        print("DIFF", vid, surf, json.dumps(diff))
    print("agree %d / %d" % (ok, ok + len(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
