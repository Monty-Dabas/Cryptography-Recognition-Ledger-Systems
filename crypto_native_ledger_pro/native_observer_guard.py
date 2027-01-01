"""Exact finite native EMK relative observer comparison (NOI-1/2).

This is a mathematical diagnostic, not a signature, encryption or authorization.
"""
from fractions import Fraction as Q

# Native basis I,K,R,RK with K^2=I, R^2=-I, KR=-RK.
I = (Q(1), Q(0), Q(0), Q(0))
K = (Q(0), Q(1), Q(0), Q(0))
R = (Q(0), Q(0), Q(1), Q(0))
RK = (Q(0), Q(0), Q(0), Q(1))
_TABLE = (
    ((1,0),(1,1),(1,2),(1,3)),
    ((1,1),(1,0),(-1,3),(-1,2)),
    ((1,2),(1,3),(-1,0),(-1,1)),
    ((1,3),(1,2),(1,1),(1,0)),
)
MAX_STEPS = 64


def packet(values):
    if type(values) not in (tuple,list) or len(values)!=4 or any(type(v) not in (int,Q) for v in values):
        raise ValueError("four exact native coefficients required")
    return tuple(Q(v) for v in values)


def mul(a,b):
    a,b=packet(a),packet(b)
    out=[Q(0)]*4
    for i,x in enumerate(a):
        for j,y in enumerate(b):
            sign,k=_TABLE[i][j]
            out[k]+=sign*x*y
    return tuple(out)


def inverse(a):
    a,b,c,d=packet(a)
    det=a*a-b*b+c*c-d*d
    if not det:
        raise ValueError("singular native packet")
    return (a/det,-b/det,-c/det,-d/det)


def _history(steps):
    if type(steps) not in (tuple,list) or len(steps)>MAX_STEPS:
        raise ValueError("bounded ordered transport sequence required")
    normalized=tuple(packet(x) for x in steps)
    for x in normalized:
        inverse(x)  # typed group carrier, not arbitrary singular states
    return normalized


def prefix_records(steps):
    p=I
    prefixes=[]
    for x in _history(steps):
        p=mul(x,p)
        prefixes.append(p)
    return tuple(prefixes)


def relative_observer_memory(expected, observed):
    """Return all relative prefix operators, not merely endpoint curvature."""
    a,b=_history(expected),_history(observed)
    if len(a)!=len(b):
        raise ValueError("same declared event schedule required")
    return tuple(mul(inverse(p),q) for p,q in zip(prefix_records(a),prefix_records(b)))


def compare_observer_paths(expected, observed):
    """A change in the supplied ordered native operators cannot be accepted.

    Requires independently trusted expected path and faithful observed readout.
    No claim about passive observation, forged sensor inputs or physical paths.
    """
    a,b=_history(expected),_history(observed)
    if len(a)!=len(b):
        return "HOLD_EVENT_SCHEDULE_MISMATCH"
    residue=relative_observer_memory(a,b)
    return "MATCH" if all(x==I for x in residue) else "HOLD_OBSERVED_INTERVENTION"


def change_reference(steps, gauge):
    """Common invertible vertex-frame changes; preserve identity of residue."""
    a=_history(steps)
    if type(gauge) not in (tuple,list) or len(gauge)!=len(a)+1:
        raise ValueError("one frame per vertex required")
    g=tuple(packet(x) for x in gauge)
    for x in g:
        inverse(x)
    return tuple(mul(mul(inverse(g[i+1]),a[i]),g[i]) for i in range(len(a)))
