"""GraphSAGE link predictor for credential-reuse steps (O12), in JAX.

Encoder: two GraphSAGE layers with mean aggregation (Hamilton et al., 2017) over the
scan-observable reachability graph, aggregating in- and out-neighbours separately
because the graph is directed. Decoder: an MLP on [h_u, h_v, pair features]. Trained
full-batch per network with binary cross-entropy; the epoch is chosen on validation
networks. Inductive: it is applied to networks (and sizes) it never saw.

JAX is used instead of PyTorch Geometric only because the development sandbox cannot
install PyTorch; the model is the standard one.
"""
from __future__ import annotations

import jax
import jax.numpy as jnp
import numpy as np
import optax

from apg.lateral import Graph, scores


def _init(key, f_node: int, f_pair: int, hidden: int = 32):
    ks = jax.random.split(key, 10)
    g = lambda k, a, b: jax.random.normal(k, (a, b)) * jnp.sqrt(2.0 / a)
    return {
        "l1": {"s": g(ks[0], f_node, hidden), "i": g(ks[1], f_node, hidden), "o": g(ks[2], f_node, hidden),
               "b": jnp.zeros(hidden)},
        "l2": {"s": g(ks[3], hidden, hidden), "i": g(ks[4], hidden, hidden), "o": g(ks[5], hidden, hidden),
               "b": jnp.zeros(hidden)},
        "d1": {"w": g(ks[6], 2 * hidden + f_pair, hidden), "b": jnp.zeros(hidden)},
        "d2": {"w": g(ks[7], hidden, 1) * 0.1, "b": jnp.zeros(1)},
    }


def _mean(h, src, dst, n):
    s = jax.ops.segment_sum(h[src], dst, num_segments=n)
    c = jax.ops.segment_sum(jnp.ones_like(src, dtype=h.dtype), dst, num_segments=n)
    return s / jnp.maximum(c, 1.0)[:, None]


def _sage(p, h, src, dst):
    n = h.shape[0]
    return jax.nn.relu(h @ p["s"] + _mean(h, src, dst, n) @ p["i"] + _mean(h, dst, src, n) @ p["o"] + p["b"])


def _logits(params, x, src, dst, pu, pv, pf):
    h = _sage(params["l2"], _sage(params["l1"], x, src, dst), src, dst)
    z = jax.nn.relu(jnp.concatenate([h[pu], h[pv], pf], axis=1) @ params["d1"]["w"] + params["d1"]["b"])
    return (z @ params["d2"]["w"] + params["d2"]["b"])[:, 0]


def _loss(params, x, src, dst, pu, pv, pf, y):
    return optax.sigmoid_binary_cross_entropy(_logits(params, x, src, dst, pu, pv, pf), y).mean()


def _arrays(g: Graph):
    return (jnp.asarray(g.x), jnp.asarray(g.edge_index[0]), jnp.asarray(g.edge_index[1]),
            jnp.asarray(g.pairs[:, 0]), jnp.asarray(g.pairs[:, 1]), jnp.asarray(g.pair_features()))


class GraphSAGELink:
    def __init__(self, hidden: int = 32, lr: float = 5e-3, epochs: int = 60, seed: int = 0):
        self.hidden, self.lr, self.epochs, self.seed = hidden, lr, epochs, seed

    def fit(self, train: list[Graph], val: list[Graph]):
        f_node, f_pair = train[0].x.shape[1], train[0].pair_features().shape[1]
        params = _init(jax.random.PRNGKey(self.seed), f_node, f_pair, self.hidden)
        opt = optax.adam(self.lr)
        state = opt.init(params)
        grad = jax.jit(jax.value_and_grad(_loss))
        data = [(_arrays(g), jnp.asarray(g.y)) for g in train]
        rng = np.random.default_rng(self.seed)
        best, self.history = (-1.0, params), []
        for epoch in range(self.epochs):
            for i in rng.permutation(len(data)):
                arrs, y = data[i]
                _, gr = grad(params, *arrs, y)
                upd, state = opt.update(gr, state, params)
                params = optax.apply_updates(params, upd)
            self.params = params
            ap = scores(val, [self.predict(g) for g in val])["AUC-PR"]
            self.history.append(ap)
            if ap > best[0]:
                best = (ap, params)
        self.params = best[1]
        self.best_epoch = int(np.argmax(self.history)) + 1
        return self

    def predict(self, g: Graph) -> np.ndarray:
        return np.asarray(jax.nn.sigmoid(_logits(self.params, *_arrays(g))), dtype=np.float32)
