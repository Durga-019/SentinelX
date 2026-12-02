from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.config import settings


class AnomalyDetectorModel:
    """Wrapper around scikit-learn IsolationForest for SOC behavioral anomaly detection."""

    FEATURE_NAMES: List[str] = [
        "login_frequency",
        "access_pattern_score",
        "data_volume_kb",
        "hour_of_day",
        "failed_ratio",
    ]

    def __init__(
        self,
        contamination: float = 0.08,
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            random_state=random_state,
        )
        self.is_trained: bool = False

    def train(self, features: np.ndarray) -> None:
        """Fit the scaler and IsolationForest model on feature vectors."""
        if features.ndim != 2 or features.shape[0] < 5:
            raise ValueError("Training requires a 2D array with at least 5 samples.")
        scaled = self.scaler.fit_transform(features)
        self.model.fit(scaled)
        self.is_trained = True

    def predict(self, features: np.ndarray) -> List[Dict[str, Any]]:
        """Predict anomaly status and normalized anomaly score (0.0-1.0) per sample."""
        self.ensure_trained()
        if features.ndim == 1:
            features = features.reshape(1, -1)

        scaled = self.scaler.transform(features)
        raw_preds = self.model.predict(scaled)
        # decision_function: higher means more normal, negative means outlier
        decision_scores = self.model.decision_function(scaled)

        results: List[Dict[str, Any]] = []
        for pred, decision in zip(raw_preds, decision_scores):
            # Convert decision score (~[-0.5, 0.5]) into [0.0, 1.0] where 1.0 = highly anomalous
            normalized_score = float(np.clip(0.5 - float(decision), 0.0, 1.0))
            results.append(
                {
                    "is_anomaly": bool(pred == -1),
                    "anomaly_score": round(normalized_score, 4),
                    "decision_score": round(float(decision), 4),
                }
            )
        return results

    def save(self, path: Optional[str] = None) -> str:
        """Persist trained model and scaler to disk using joblib."""
        target_path = Path(path or settings.ANOMALY_MODEL_PATH)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "scaler": self.scaler,
            "model": self.model,
            "is_trained": self.is_trained,
            "feature_names": self.FEATURE_NAMES,
        }
        joblib.dump(payload, target_path)
        return str(target_path)

    def load(self, path: Optional[str] = None) -> bool:
        """Load persisted model and scaler from disk if available."""
        target_path = Path(path or settings.ANOMALY_MODEL_PATH)
        if not target_path.exists():
            return False
        payload = joblib.load(target_path)
        self.scaler = payload["scaler"]
        self.model = payload["model"]
        self.is_trained = bool(payload.get("is_trained", True))
        return True

    def ensure_trained(self) -> None:
        """Ensure model is ready for inference by loading or fitting baseline data."""
        if self.is_trained:
            return
        if self.load():
            return
        baseline = self._generate_baseline_training_data()
        self.train(baseline)

    def _generate_baseline_training_data(self, n_samples: int = 250) -> np.ndarray:
        """Generate realistic normal SOC telemetry baseline for cold-start inference."""
        rng = np.random.default_rng(self.random_state)
        login_frequency = rng.poisson(lam=2.5, size=n_samples).astype(float) + 1.0
        access_pattern_score = rng.uniform(1.0, 5.0, size=n_samples)
        data_volume_kb = rng.lognormal(mean=4.0, sigma=0.7, size=n_samples)
        hour_of_day = rng.integers(8, 19, size=n_samples).astype(float)
        failed_ratio = rng.uniform(0.0, 0.15, size=n_samples)

        # Inject a small fraction of synthetic outliers consistent with contamination
        n_outliers = max(5, int(n_samples * self.contamination))
        outlier_idx = rng.choice(n_samples, size=n_outliers, replace=False)
        login_frequency[outlier_idx] = rng.uniform(15.0, 45.0, size=n_outliers)
        access_pattern_score[outlier_idx] = rng.uniform(12.0, 30.0, size=n_outliers)
        data_volume_kb[outlier_idx] = rng.uniform(25000.0, 120000.0, size=n_outliers)
        hour_of_day[outlier_idx] = rng.integers(1, 5, size=n_outliers).astype(float)
        failed_ratio[outlier_idx] = rng.uniform(0.65, 1.0, size=n_outliers)

        return np.column_stack(
            [
                login_frequency,
                access_pattern_score,
                data_volume_kb,
                hour_of_day,
                failed_ratio,
            ]
        )
