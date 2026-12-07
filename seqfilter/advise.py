"""Column-order advisor: measures, on a sample of real rows, how many bytes of each row the
filter must read before its decision, for the current column order and for the best order
of the columns it uses (if you control how the data is written)."""
from __future__ import annotations

import itertools
import random

import numpy as np

from . import ref


def _load_sample(path, filt, max_rows, max_bytes=64 << 20):
    with open(path, "rb") as fh:
        data = fh.read(max_bytes)
    if len(data) == max_bytes:
        data = data[: data.rfind(b"\n") + 1]
    rows = ref.split_rows(data, filt.delimiter.encode(), filt.quote)
    if filt._has_header:
        next(rows, None)
    out = []
    for _, fields in rows:
        out.append(fields)
        if len(out) >= max_rows:
            break
    return out


class _Model:
    def __init__(self, filt, sample):
        self.terms = filt.terms
        self.atoms = sorted({a for t in self.terms for a in t}, key=lambda a: a.describe(filt.columns))
        self.used = sorted({c for a in self.atoms for c in a.cols})
        ncol = len(filt.columns)
        R = len(sample)
        self.W = np.zeros((R, ncol))
        for r, fields in enumerate(sample):
            for c in range(ncol):
                self.W[r, c] = (len(fields[c]) if c < len(fields) else 0) + 1
        self.V = np.array([[ref.atom_value(a, f) for a in self.atoms] for f in sample], dtype=bool)
        self.aidx = {a: i for i, a in enumerate(self.atoms)}
        self.row_len = self.W.sum(axis=1)

    def cost(self, order, rows=slice(None)):
        """Mean bytes until decision for a full column order (list of column indices)."""
        W = self.W[rows][:, order]
        ends = np.cumsum(W, axis=1)
        pos = {c: i for i, c in enumerate(order)}
        V = self.V[rows]
        T = np.stack([ends[:, max(pos[c] for c in a.cols)] for a in self.atoms], axis=1)
        sat_min = np.full(len(V), np.inf)
        dead_max = np.zeros(len(V))
        all_dead = np.ones(len(V), dtype=bool)
        for t in self.terms:
            ix = [self.aidx[a] for a in t]
            tv, tt = V[:, ix], T[:, ix]
            ok = tv.all(axis=1)
            sat = np.where(ok, tt.max(axis=1), np.inf)
            kill = np.where(~tv, tt, np.inf).min(axis=1)
            sat_min = np.minimum(sat_min, sat)
            all_dead &= ~ok
            dead_max = np.maximum(dead_max, np.where(np.isinf(kill), 0, kill))
        stop = np.minimum(sat_min, np.where(all_dead, dead_max, np.inf))
        stop = np.where(np.isinf(stop), ends[:, -1], stop)
        return float(stop.mean())


def advise(filt, path, max_rows=20000, seed=0):
    sample = _load_sample(path, filt, max_rows)
    if not sample:
        return "advise: no rows in sample"
    m = _Model(filt, sample)
    ncol = len(filt.columns)
    names = filt.columns
    current = list(range(ncol))
    cur = m.cost(current)
    avg_row = float(m.row_len.mean())
    rest = [c for c in range(ncol) if c not in m.used]

    search_rows = slice(0, min(len(sample), 5000))
    def score(front):
        return m.cost(list(front) + rest, search_rows)

    if len(m.used) <= 7:
        best = list(min(itertools.permutations(m.used), key=score))
    else:
        rng = random.Random(seed)
        best, best_s = None, float("inf")
        for _ in range(8):
            cand = m.used[:]
            rng.shuffle(cand)
            s = score(cand)
            improved = True
            while improved:
                improved = False
                for i in range(len(cand)):
                    for j in range(len(cand)):
                        if i == j:
                            continue
                        c2 = cand[:]
                        c2.insert(j, c2.pop(i))
                        s2 = score(c2)
                        if s2 < s - 1e-9:
                            cand, s, improved = c2, s2, True
            if s < best_s:
                best, best_s = cand, s
    new = m.cost(best + rest)
    match = float(np.mean([any(all(m.V[r, m.aidx[a]] for a in t) for t in m.terms)
                           for r in range(len(sample))]))
    lines = [
        f"sample: {len(sample)} rows, average row {avg_row:.0f} bytes, {100 * match:.2f}% match",
        f"current column order : decision after {cur:.1f} bytes on average ({100 * cur / avg_row:.0f}% of the row)",
        f"suggested order      : decision after {new:.1f} bytes on average ({100 * new / avg_row:.0f}% of the row)",
        "to get it, write these columns first, in this order:",
        "  " + ", ".join(names[c] for c in best),
    ]
    if best == m.used and abs(new - cur) < 0.05 * max(cur, 1):
        lines.append("(the current order is already about as good as it gets)")
    return "\n".join(lines)
