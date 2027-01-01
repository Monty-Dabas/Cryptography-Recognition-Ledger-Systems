"""Exact lifted EMK seam-memory path codec and experimental ML-DSA-65 adapter.

No change to legacy HMAC certificates; no production authorization or encryption.
"""
import json
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric import mldsa

DOMAIN = b"RKF-EMK-SEAM-PATH-V2"
MAX_POINTS = 64
MAX_TICKS = 2**31-1
MAX_MESSAGE = 32768


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _tick(x):
    _require(type(x) is int and abs(x) <= MAX_TICKS, "bounded exact integer tick required")
    return x


def _sequence(values, minimum):
    _require(type(values) in (list, tuple) and minimum <= len(values) <= MAX_POINTS,
             "bounded ordered tick sequence required")
    return tuple(_tick(x) for x in values)


def _label(s):
    _require(type(s) is str and 0 < len(s) <= 128 and s.isascii() and
             all(32 < ord(ch) < 127 for ch in s), "nonempty ASCII context label required")
    return s


def _modulus(t):
    _require(type(t) is int and 2 <= t <= MAX_TICKS and t % 2 == 0,
             "even positive ticks-per-turn required")
    return t


def _canonical(record):
    return json.dumps(record, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


@dataclass(frozen=True)
class SeamPath:
    phase_ticks: tuple[int, ...]
    connection_ticks: tuple[int, ...]
    ticks_per_turn: int
    scope: str
    record_id: str
    payload_anchor: str

    def __post_init__(self):
        object.__setattr__(self, "phase_ticks", _sequence(self.phase_ticks, 1))
        object.__setattr__(self, "connection_ticks", _sequence(self.connection_ticks, 0))
        _modulus(self.ticks_per_turn)
        _label(self.scope)
        _label(self.record_id)
        _require(type(self.payload_anchor) is str and len(self.payload_anchor) == 64 and
                 all(x in "0123456789abcdef" for x in self.payload_anchor),
                 "lowercase 32-byte payload digest required")


def encode_path(path):
    _require(type(path) is SeamPath, "typed SeamPath required")
    p, c, t = path.phase_ticks, path.connection_ticks, path.ticks_per_turn
    d = tuple(b-a for a,b in zip(p,p[1:]))
    turn = tuple(b-a for a,b in zip(d,d[1:]))
    w0,q0 = divmod(p[0],t)
    we,qe = divmod(p[-1],t)
    # Retain signed *unwrapped* transitions and ordered connection ledger.
    # Visible curvature and return are derived diagnostics, not identity.
    record = {
        "version": "EMK-SEAM-PATH-V2",
        "ticks_per_turn": t, "scope": path.scope, "record_id": path.record_id,
        "payload_anchor": path.payload_anchor,
        "visible": {"point_count": len(p), "end_phase": qe, "end_sheet": we,
                    "curvature_abs_sum": sum(abs((x+t//2)%t-t//2) for x in turn),
                    "holonomy_mod": sum(c)%t},
        "seam_memory": {"initial_phase": q0, "initial_sheet": w0,
                        "initial_tangent": d[0] if d else None,
                        "signed_turns": list(turn), "ordered_connection": list(c)},
    }
    result = _canonical(record)
    _require(len(result) <= MAX_MESSAGE, "encoded size limit")
    return result


def decode_path(data):
    _require(type(data) is bytes and 0 < len(data) <= MAX_MESSAGE,
             "bounded canonical message bytes required")
    try:
        r = json.loads(data)
        t = _modulus(r["ticks_per_turn"])
        v,m = r["visible"],r["seam_memory"]
        n = v["point_count"]
        _require(type(n) is int and 1 <= n <= MAX_POINTS, "invalid point count")
        q,w,d,turn = m["initial_phase"],m["initial_sheet"],m["initial_tangent"],m["signed_turns"]
        _require(type(q) is int and 0 <= q < t and type(w) is int and abs(w) <= MAX_TICKS,
                 "invalid initial lift")
        _require(type(turn) is list and len(turn) == max(0,n-2) and
                 all(type(x) is int and abs(x) <= 4*MAX_TICKS for x in turn),
                 "invalid signed turn record")
        p = [_tick(w*t+q)]
        if n == 1:
            _require(d is None, "single point cannot have tangent")
        else:
            _require(type(d) is int and abs(d) <= 2*MAX_TICKS, "invalid initial tangent")
            p.append(_tick(p[-1]+d))
            for a in turn:
                d += a
                _require(abs(d) <= 2*MAX_TICKS, "tangent outside carrier")
                p.append(_tick(p[-1]+d))
        path = SeamPath(tuple(p), m["ordered_connection"], t, r["scope"],
                        r["record_id"],r["payload_anchor"])
        # Strict parse + exact re-encoding refuses extra/duplicate fields,
        # altered derived summary, ambiguous numeric types and noncanonical JSON.
        _require(encode_path(path) == data, "noncanonical or inconsistent path record")
        return path
    except (KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid path record") from exc


def sign_path(private_key, path):
    """Sign canonical full transcript using standard ML-DSA-65 with fixed context."""
    _require(isinstance(private_key, mldsa.MLDSA65PrivateKey), "ML-DSA-65 private key required")
    data = encode_path(path)
    return data, private_key.sign(data, context=DOMAIN)


def verify_path(public_key, data, signature, *, expected_scope, expected_record_id,
                expected_payload_anchor):
    """Public-key verification and explicit intended context check; not replay state."""
    _require(isinstance(public_key, mldsa.MLDSA65PublicKey), "ML-DSA-65 public key required")
    _require(type(signature) is bytes and len(signature) == 3309, "invalid signature length")
    path = decode_path(data)
    _require((path.scope,path.record_id,path.payload_anchor) ==
             (expected_scope,expected_record_id,expected_payload_anchor),
             "unexpected record context")
    public_key.verify(signature, data, context=DOMAIN)
    return path
