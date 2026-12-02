"""Verifier mutants: each removes or weakens one check. The suite must fail for every one."""
import os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M = [
 ("verify.py", "if cpo_digest != aa[9]:", "if False:"),
 ("verify.py", "if sha256(b[3]) != cpo[4][1]:", "if False:"),
 ("verify.py", "        if ad != val:", "        if False:"),
 ("verify.py", "if terms[2] != EXPECTED_ABP:", "if False:"),
 ("verify.py", "if terms[3] != atp:", "if False:"),
 ("verify.py", "if cpo[6] != terms[4]:", "if False:"),
 ("verify.py", "if not terms[5][0] <= terms[5][1]:", "if False:"),
 ("verify.py", "if not 1 <= terms[10][1] <= U64_MAX:", "if False:"),
 ("verify.py", '            raise Fail(14, "uri " + u)', "            pass"),
 ("verify.py", '        if not is_cbap1_uri(acc[1]):', "        if False:"),
 ("verify.py", 'if not 1 <= len(terms[7][2].encode("utf-8")) <= 64:', "if False:"),
 ("verify.py", "if not referenced <= present:", "if False:"),
 ("verify.py", "if not present <= referenced:", "if False:"),
 ("verify.py", "aa[3] == terms[1] and ", ""),
 ("verify.py", "and aa[8] == terms[5][1]", ""),
 ("verify.py", 'if H("agent-contestation-forum-terms-v1", forum_terms) != ea[3]:', "if False:"),
 ("verify.py", "if ea[9] != terms[7][2]:", "if False:"),
 ("verify.py", 'if fa is ABSENT or ', 'if fa is not ABSENT and '),
 ("verify.py", "ev[3] == auth_digest and ", ""),
 ("verify.py", "ev[4] == terms[1] and ", ""),
 ("verify.py", "and ev[6] == cpo_digest", ""),
 ("verify.py", "er[4] == sha256(b[5]) and ", ""),
 ("verify.py", "if not (nb <= ev[8] <= er[8] <= na):", "if not (nb <= ev[8] and er[8] <= na):"),
 ("verify.py", "if deadline > U64_MAX:", "if False:"),
 ("verify.py", "ea[8] <= nb and ", ""),
 ("verify.py", "and ea[5] >= deadline", ""),
 ("verify.py", "terms[14] <= ev[8] and ", ""),
 ("verify.py", "if not any(acc[2] >= deadline", "if not any(acc[2] >= 0"),
 ("verify.py", "elif vt < deadline:", "elif vt <= deadline:"),
 ("verify.py", "if vt < er[8]:", "if vt <= er[8]:"),
 ("verify.py", "if len(pairs) > MAX_POLICY_PAIRS:", "if False:"),
 ("verify.py", "any(digs[i] > digs[i + 1] for i in range(len(digs) - 1)) or ", ""),
 ("verify.py", "len(set(digs)) != len(digs) or ", ""),
 ("verify.py", "if kid != got[signer_label].encode(\"utf-8\"):", "if False:"),
 ("verify.py", "if len(matches) != 1:", "if len(matches) < 1:"),
 ("verify.py", "if h4 and not (type(alg) is int and alg == -19):", "if False:"),
 ("verify.py", "if len(sig) != 64:", "if False:"),
 ("verify.py", "alg == -19 and type(kid)", "alg in (-19, -8) and type(kid)"),
 ("verify.py", "if unprot.items:", "if False:"),
 ("verify.py", "tags == [18]", "18 in tags"),
 ("verify.py", 'if e["role"] != "forum-role" or ', 'if '),
 ("verify.py", "if not (type(vt) is int and 0 <= vt <= U64_MAX):", "if not (isinstance(vt, int) and 0 <= vt <= U64_MAX):"),
 ("verify.py", 'if f.boundary == 6 and sig:', 'if f.boundary == 6:'),
 ("verify.py", "    r.set(notice_evidence=\"not_claimed\")\n", "    pass\n"),
 ("ed25519_strict.py", "if not (0 <= S < L):", "if False:"),
 ("ed25519_strict.py", "if not _is_ident(_mul(L, A)) or _is_ident(A):", "if _is_ident(A):"),
 ("ed25519_strict.py", "if not _is_ident(_mul(L, R)) or _is_ident(R):", "if False:"),
 ("ed25519_strict.py", "    if y >= p:\n        return None", "    y %= p"),
 ("ed25519_strict.py", "return None if sign else 0", "return 0"),
 ("uri.py", 'if not re.fullmatch(r"[1-9][0-9]*", port) or int(port) > 65535:', 'if port == "" or int(port) == 0 or int(port) > 65535:'),
 ("uri.py", 'if m.group("host") == "":', "if False:"),
 ("uri.py", r'IPVFUTURE = rf"v[0-9A-Fa-f]+\.[{UNRESERVED}{SUB_DELIMS}:]+"', r'IPVFUTURE = rf"v[0-9A-Fa-f]+\.[{UNRESERVED}{SUB_DELIMS}:]*"'),
 ("dcbor.py", "            if v < minimum:\n                raise DecodeError(\"non-shortest argument\")", "            pass"),
 ("dcbor.py", "if prev is not None and not (prev < kenc):", "if False:"),
 ("dcbor.py", "                if kenc in seen:\n                    raise DecodeError(\"duplicate map key\")", "                pass"),
 ("dcbor.py", "if v and depth + 1 > MAX_NESTING_DEPTH:\n                raise DecodeError(\"nesting depth\")\n            return [", "if False:\n                pass\n            return ["),
 ("dcbor.py", "            if ai in (20, 21, 22):", "            if ai in (20, 21, 22, 23):"),
 ("dcbor.py", "    if dec.i != len(data):\n        raise DecodeError(\"trailing bytes\")", "    pass"),
]
killed = 0
for i, (f, a, b) in enumerate(M):
    d = tempfile.mkdtemp()
    shutil.copytree(os.path.join(ROOT, "cbap1"), os.path.join(d, "cbap1"))
    shutil.copytree(os.path.join(ROOT, "tests"), os.path.join(d, "tests"))
    fp = os.path.join(d, "cbap1", f)
    src = open(fp).read()
    if src.count(a) != 1:
        print("MUTANT %d anchor not unique/found: %r" % (i, a)); sys.exit(2)
    open(fp, "w").write(src.replace(a, b))
    r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); import runpy; runpy.run_module('tests.test_all', run_name='__main__')" % d], capture_output=True, text=True, cwd=d)
    dead = r.returncode != 0
    killed += dead
    print(("killed " if dead else "SURVIVED ") + "%2d %s: %s" % (i, f, a.strip()[:70]))
    shutil.rmtree(d)
print("mutants killed %d/%d" % (killed, len(M)))
sys.exit(0 if killed == len(M) else 1)
