"""On-device diagonal metric learning for frozen, unit-length face embeddings.

For a unit anchor a, same-person p and reviewed stranger n, minimize the smoothed
hinge margin + cos_w(a,n) - cos_w(a,p). Only per-coordinate weights are learned.
"""
import numpy as np

MIN_PERSON = 10
MIN_STRANGERS = 3
FOLDS = 3
MIN_WEIGHT, MAX_WEIGHT = 0.65, 1.35


def project(rows, weights):
    if weights is None:
        return rows
    scaled = rows * np.sqrt(weights)
    return scaled / np.maximum(np.linalg.norm(scaled, axis=-1, keepdims=True), 1e-12)


def distinct(rows):
    if not len(rows):
        return rows
    x = np.array(rows, dtype=np.float64, copy=True)
    if x.ndim != 2 or not np.isfinite(x).all():
        raise ValueError("Invalid training samples.")
    norms = np.linalg.norm(x, axis=1, keepdims=True)
    if not np.allclose(norms, 1, atol=0.005):
        raise ValueError("Invalid training sample length.")
    x /= norms
    # Keep capture order so adjacent frames mostly stay together in validation.
    _, first = np.unique(x.round(5), axis=0, return_index=True)
    return x[np.sort(first)]


def _bounded(rows):
    # Bound the hard-mining matrices even after many enrollment sessions.
    return rows if len(rows) <= 128 else rows[np.linspace(0, len(rows) - 1, 128, dtype=int)]


def _cos_gradient(x, y, score):
    # x and y have unit weighted norm. Differentiate both normalization terms.
    return x * y - 0.5 * score[:, None] * (x * x + y * y)


def fit(groups, strangers):
    """Deterministic batch-hard triplets, balanced by enrolled person."""
    groups = [_bounded(g) for g in groups]
    negatives = _bounded(strangers)
    weights = np.ones(negatives.shape[1])
    for step in range(32):
        gradient = 0.05 * (weights - 1)
        n = negatives / np.sqrt((negatives ** 2) @ weights)[:, None]
        for rows in groups:
            a = rows / np.sqrt((rows ** 2) @ weights)[:, None]
            pos = (a * weights) @ a.T
            np.fill_diagonal(pos, np.inf)
            neg = (a * weights) @ n.T
            pi, ni = pos.argmin(axis=1), neg.argmax(axis=1)
            cp, cn = pos.min(axis=1), neg.max(axis=1)
            # Derivative of temperature-scaled softplus with a 0.25 margin.
            slope = 1 / (1 + np.exp((cp - cn - 0.25) / 0.15))
            diff = _cos_gradient(a, n[ni], cn) - _cos_gradient(a, a[pi], cp)
            gradient += (slope[:, None] * diff).mean(axis=0) / len(groups)
        weights = np.clip(weights - (3 / np.sqrt(step + 1)) * gradient, MIN_WEIGHT, MAX_WEIGHT)
    return weights.astype(np.float32)


def _nearest(queries, gallery):
    return np.concatenate([(batch @ gallery.T).max(axis=1)
                           for batch in np.array_split(queries, (len(queries) + 127) // 128)])


def compare(groups, strangers, cutoff, *, angles=None, angle_cutoff=None):
    """Hold out one block per group. Angle samples train the metric but never enter the gallery."""
    if not groups or min(map(len, groups)) < MIN_PERSON or len(strangers) < MIN_STRANGERS:
        raise ValueError("Insufficient distinct training samples.")
    if any(g.shape[1] != strangers.shape[1] for g in groups):
        raise ValueError("Incompatible training samples.")
    if angles is None:
        angles = [g[:0] for g in groups]
    if len(angles) != len(groups) or any(a.shape[1:] != strangers.shape[1:] for a in angles):
        raise ValueError("Incompatible angle samples.")
    angle_cutoff = max(cutoff, angle_cutoff or cutoff)
    all_people = np.vstack(groups)
    # A query copied from any enrollment cannot count as a held-out angle.
    angles = [a[_nearest(a, all_people) <= 0.99999] if len(a) else a for a in angles]
    if (_nearest(strangers, np.vstack([all_people, *angles])) > 0.99999).any():
        raise ValueError("An enrolled sample is also marked as a stranger. Check your labels.")
    parts = [np.array_split(g, FOLDS) for g in [*groups, strangers]]
    angle_parts = [np.array_split(a, FOLDS) for a in angles]
    genuine, impostors, turned = [[], []], [[], []], [[], []]
    for fold in range(FOLDS):
        *train, negatives = [np.vstack([b for i, b in enumerate(p) if i != fold]) for p in parts]
        *held, unknown = [p[fold] for p in parts]
        positives = [np.vstack([base, *(b for i, b in enumerate(p) if i != fold)])
                     for base, p in zip(train, angle_parts)]
        for index, weights in enumerate((None, fit(positives, negatives))):
            for query, gallery, extra in zip(held, train, angle_parts):
                templates = project(gallery, weights)
                genuine[index].append(_nearest(project(query, weights), templates))
                if len(extra[fold]):
                    turned[index].append(_nearest(project(extra[fold], weights), templates))
            # An unknown person must fail against every enrolled template.
            impostors[index].append(_nearest(project(unknown, weights), project(all_people, weights)))
    g0, g1 = map(np.concatenate, genuine)
    n0, n1 = map(np.concatenate, impostors)

    a0, a1 = [np.concatenate(t) if t else np.empty(0) for t in turned]

    def report(g, n, a):
        return {"rejected": int((g < cutoff).sum()), "accepted": int((n >= cutoff).sum()),
                "angle_rejected": int((a < angle_cutoff).sum()),
                "gap": round(float(g.min() - n.max()), 5)}

    before, after = report(g0, n0, a0), report(g1, n1, a1)
    weights = fit([np.vstack([g, a]) for g, a in zip(groups, angles)], strangers)
    # The refit must also reject every reviewed stranger at the unchanged cutoff.
    final_scores = _nearest(project(strangers, weights), project(all_people, weights))
    improved = (after["rejected"] < before["rejected"] or after["accepted"] < before["accepted"]
                or after["angle_rejected"] < before["angle_rejected"]
                or after["gap"] > before["gap"] + 0.001)
    eligible = (improved and not ((g0 >= cutoff) & (g1 < cutoff)).any()
                and not ((a0 >= angle_cutoff) & (a1 < angle_cutoff)).any()
                and not after["accepted"] and np.all(final_scores < cutoff))
    return weights, {"before": before, "after": after, "eligible": bool(eligible),
                     "allowed": len(g0), "strangers": len(n0), "cutoff": cutoff,
                     "angles": len(a0), "angle_cutoff": angle_cutoff}
