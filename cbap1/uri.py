"""CBAP-1 https URI predicate (draft-pinto-cbap-1-01, Section 5.1), from RFC 3986 Appendix A ABNF."""
import re

UNRESERVED = r"A-Za-z0-9\-._~"
SUB_DELIMS = r"!$&'()*+,;="
PCT = r"%[0-9A-Fa-f]{2}"
PCHAR = rf"(?:[{UNRESERVED}{SUB_DELIMS}:@]|{PCT})"
SEGMENT = rf"{PCHAR}*"
PATH_ABEMPTY = rf"(?:/{SEGMENT})*"
QUERY = rf"(?:{PCHAR}|[/?])*"
REG_NAME = rf"(?:[{UNRESERVED}{SUB_DELIMS}]|{PCT})*"
DEC_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])"
IPV4 = rf"{DEC_OCTET}\.{DEC_OCTET}\.{DEC_OCTET}\.{DEC_OCTET}"
H16 = r"[0-9A-Fa-f]{1,4}"
LS32 = rf"(?:{H16}:{H16}|{IPV4})"
IPV6 = (
    "(?:"
    + "|".join(
        [
            rf"(?:{H16}:){{6}}{LS32}",
            rf"::(?:{H16}:){{5}}{LS32}",
            rf"(?:{H16})?::(?:{H16}:){{4}}{LS32}",
            rf"(?:(?:{H16}:){{0,1}}{H16})?::(?:{H16}:){{3}}{LS32}",
            rf"(?:(?:{H16}:){{0,2}}{H16})?::(?:{H16}:){{2}}{LS32}",
            rf"(?:(?:{H16}:){{0,3}}{H16})?::{H16}:{LS32}",
            rf"(?:(?:{H16}:){{0,4}}{H16})?::{LS32}",
            rf"(?:(?:{H16}:){{0,5}}{H16})?::{H16}",
            rf"(?:(?:{H16}:){{0,6}}{H16})?::",
        ]
    )
    + ")"
)
# "v" is an ABNF literal, so case-insensitive (RFC 5234 Section 2.3): "V1.a" is IPvFuture too
IPVFUTURE = rf"[vV][0-9A-Fa-f]+\.[{UNRESERVED}{SUB_DELIMS}:]+"
IP_LITERAL = rf"\[(?:{IPV6}|{IPVFUTURE})\]"
HOST = rf"(?:{IP_LITERAL}|{IPV4}|{REG_NAME})"
PORT = r"[0-9]*"

_URI = re.compile(
    rf"https://(?P<host>{HOST})(?::(?P<port>{PORT}))?(?P<path>{PATH_ABEMPTY})(?:\?(?P<query>{QUERY}))?",
    re.ASCII,
)


def is_cbap1_uri(s):
    if not isinstance(s, str):
        return False
    try:
        s.encode("ascii")
    except UnicodeEncodeError:
        return False  # RFC 3986 URIs are ASCII; no IRI handling in CBAP-1
    m = _URI.fullmatch(s)
    if not m:
        return False  # covers scheme case, userinfo, fragment, brackets outside IP-literal, bad pct
    if m.group("host") == "":
        return False  # authority must contain a non-empty host
    port = m.group("port")
    if port is not None:
        # validated in received lexical form: 1..9 first digit, shortest form, 1..65535
        if not re.fullmatch(r"[1-9][0-9]*", port) or int(port) > 65535:
            return False
    return True
