"""Convert a pickled LogLens model (0.13 or earlier) to the portable .npz format.

    python scripts/export_default_model.py old_model.pkl src/loglens/assets/default_model.npz

Run it with a scikit-learn that can still read the pickle. It checks that both
models give the same answers on 20,000 random rows before it reports success.
"""

import sys

import joblib
import numpy as np

from loglens.detection.portable_model import load_portable, save_portable, to_portable

src, dst = sys.argv[1:3]
blob = joblib.load(src)
clf = blob["clf"] if isinstance(blob, dict) else blob
save_portable(to_portable(clf), dst, encrypted=False)
new = load_portable(dst)

rng = np.random.default_rng(0)
thresholds = new.arrays["threshold"] if new.kind == "forest" else np.array([-3.0, 3.0])
X = rng.uniform(thresholds.min() - 1, thresholds.max() + 1, (20_000, clf.n_features_in_))
X[::2] = rng.normal(0, 1, X[::2].shape)
worst = float(np.abs(clf.predict_proba(X) - new.predict_proba(X)).max())
same = bool((clf.predict(X) == new.predict(X)).all())
print(f"max probability difference {worst:.2e}, identical predictions: {same}")
sys.exit(0 if same and worst < 1e-9 else 1)
