"""Fit and serve Isolation Forest models using the same event schema."""
from collections import defaultdict
from datetime import datetime, timezone
import logging
from pathlib import Path
from threading import Lock
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


def event_features(event):
    hour = event.timestamp.hour
    action = event.action_type
    return {
        'login_hour': hour,
        'session_duration': event.session_duration_minutes or 0,
        'file_access_count': int(action in ('file_access', 'file_download')),
        'command_count': int(action == 'command'),
        'failed_login_count': int(action == 'failed_login'),
        'sensitive_access_count': int(event.sensitivity_level in ('high', 'critical')),
        'data_export_count': int(action == 'data_export'),
        'privilege_escalation_count': int(action == 'privilege_escalation'),
        'after_hours_activity': int(hour < 7 or hour > 20),
        'weekend_activity': int(event.timestamp.weekday() >= 5),
    }


class MLEngine:
    feature_columns = [
        'login_hour', 'session_duration', 'file_access_count', 'command_count',
        'failed_login_count', 'sensitive_access_count', 'data_export_count',
        'privilege_escalation_count', 'after_hours_activity', 'weekend_activity'
    ]

    def __init__(self, model_dir='models/saved'):
        self.directory = Path(model_dir)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.bundles = {}
        self.lock = Lock()

    def initialize_models(self):
        for path in self.directory.glob('*.joblib'):
            try:
                key = None if path.stem == 'global' else int(path.stem)
                bundle = joblib.load(path)
                if bundle['columns'] == self.feature_columns and hasattr(bundle['model'], 'offset_'):
                    self.bundles[key] = bundle
            except Exception:
                logger.exception('Could not load model %s', path.name)

    def extract_features(self, data):
        frame = pd.DataFrame([data] if isinstance(data, dict) else data)
        if frame.empty or not set(frame.columns).intersection(self.feature_columns):
            raise ValueError('Expected behavioral features')
        values = frame.reindex(columns=self.feature_columns, fill_value=0).fillna(0).to_numpy(dtype=float)
        if not np.isfinite(values).all():
            raise ValueError('Features must be finite')
        return values

    def _train(self, data, key, evaluation=None):
        if key is not None and (type(key) is not int or key <= 0):
            raise ValueError('Invalid user ID')
        if len(data) < (5 if key else 10):
            return False
        values = self.extract_features(data)
        scaler = StandardScaler()
        model = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
        model.fit(scaler.fit_transform(values))
        metrics = None
        if evaluation:
            features, labels = zip(*evaluation)
            predicted = model.predict(scaler.transform(self.extract_features(list(features)))) == -1
            precision, recall, f1, _ = precision_recall_fscore_support(
                labels, predicted, average='binary', zero_division=0)
            tn, fp, fn, tp = confusion_matrix(labels, predicted, labels=[False, True]).ravel()
            metrics = dict(precision=float(precision), recall=float(recall), f1=float(f1),
                           tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp), samples=len(labels))
        bundle = dict(model=model, scaler=scaler, columns=self.feature_columns, samples=len(data),
                      trained_at=datetime.now(timezone.utc).isoformat(), evaluation=metrics)
        # Publish the fitted model and scaler together. Keep the old pair if writing fails.
        target = self.directory / f"{key or 'global'}.joblib"
        temp = target.with_suffix(f'.{uuid4().hex}.tmp')
        with self.lock:
            try:
                joblib.dump(bundle, temp)
                temp.replace(target)
                self.bundles[key] = bundle
            finally:
                temp.unlink(missing_ok=True)
        return True

    def train_global_model(self, data):
        return self._train(data, None)

    def train_user_model(self, user_id, data):
        return self._train(data, user_id)

    def get_model_stats(self, user_id=None):
        bundle = self.bundles.get(user_id)
        result = dict(trained=bool(bundle), user_models=len(self.bundles) - int(None in self.bundles),
                      feature_columns=self.feature_columns, model_type='user_specific' if user_id else 'global')
        if bundle:
            result.update({k: bundle[k] for k in ('trained_at', 'samples', 'evaluation')})
            result.update(n_estimators=bundle['model'].n_estimators,
                          contamination=bundle['model'].contamination)
        return result

    def batch_detect(self, data, user_id=None):
        key = user_id if user_id in self.bundles else None
        bundle = self.bundles.get(key)
        if not bundle:
            raise RuntimeError('Model has not been trained')
        scaled = bundle['scaler'].transform(self.extract_features(data))
        scores = bundle['model'].decision_function(scaled)
        return [dict(is_anomalous=bool(score < 0),
                     anomaly_score=round(float(np.clip((0.5 - score) * 100, 0, 100)), 2),
                     raw_score=round(float(score), 4),
                     model_type='user_specific' if key else 'global',
                     feature_contributions={name: round(abs(float(value)), 2)
                                            for name, value in zip(self.feature_columns, row)})
                for row, score in zip(scaled, scores)]

    def detect_anomaly(self, behavior_data, user_id=None):
        return self.batch_detect([behavior_data], user_id)[0]

    def score_events(self, events):
        if not events:
            return
        user_id = events[0].user_id
        results = self.batch_detect([event_features(event) for event in events], user_id)
        for event, result in zip(events, results):
            event.is_anomalous = result['is_anomalous']
            event.anomaly_score = result['anomaly_score']
            event.anomaly_features = result['feature_contributions']
            event.processed = True

    def retrain_all_models(self):
        from models.behavior import BehaviorLog
        from flask import current_app
        from utils.helpers import evaluation_events

        logs = BehaviorLog.query.order_by(BehaviorLog.timestamp.desc()).limit(20000).all()
        grouped = defaultdict(list)
        demo = current_app.config['DEMO_MODE']
        for event in logs:
            if demo and (event.raw_data or {}).get('source') != 'demo_baseline':
                continue
            if event.is_anomalous:
                continue
            grouped[event.user_id].append(event_features(event))
        records = [record for group in grouped.values() for record in group]
        evaluation = [(event_features(event), label) for event, label in evaluation_events()] if demo else None
        if not self._train(records, None, evaluation):
            return False
        for key, group in grouped.items():
            if len(group) >= 5:
                self.train_user_model(key, group)
        return True


class AutoencoderAnomalyDetector:
    """
    Optional: Deep Learning-based anomaly detection using Autoencoder
    For advanced use cases requiring non-linear feature interactions
    """

    def __init__(self, input_dim=10, encoding_dim=5):
        self.input_dim = input_dim
        self.encoding_dim = encoding_dim
        self.model = None
        self.scaler = StandardScaler()
        self.threshold = None

    def build_model(self):
        """Build autoencoder model"""
        try:
            from tensorflow.keras.models import Model
            from tensorflow.keras.layers import Input, Dense
            from tensorflow.keras.optimizers import Adam

            # Encoder
            input_layer = Input(shape=(self.input_dim,))
            encoded = Dense(self.encoding_dim * 2, activation='relu')(input_layer)
            encoded = Dense(self.encoding_dim, activation='relu')(encoded)

            # Decoder
            decoded = Dense(self.encoding_dim * 2, activation='relu')(encoded)
            decoded = Dense(self.input_dim, activation='linear')(decoded)

            # Autoencoder
            self.model = Model(input_layer, decoded)
            self.model.compile(optimizer=Adam(learning_rate=0.001), loss='mse')

            return True
        except ImportError:
            logger.warning("TensorFlow not available, autoencoder disabled")
            return False

    def train(self, X, epochs=50, batch_size=32, validation_split=0.1):
        """Train autoencoder"""
        if self.model is None:
            if not self.build_model():
                return False

        # Scale data
        X_scaled = self.scaler.fit_transform(X)

        # Train
        history = self.model.fit(
            X_scaled, X_scaled,
            epochs=epochs,
            batch_size=batch_size,
            validation_split=validation_split,
            verbose=0
        )

        # Calculate threshold (95th percentile of reconstruction error)
        predictions = self.model.predict(X_scaled)
        mse = np.mean(np.power(X_scaled - predictions, 2), axis=1)
        self.threshold = np.percentile(mse, 95)

        return True

    def detect(self, X):
        """Detect anomalies using reconstruction error"""
        if self.model is None or self.threshold is None:
            return {'error': 'Model not trained'}

        X_scaled = self.scaler.transform(X)
        predictions = self.model.predict(X_scaled)
        mse = np.mean(np.power(X_scaled - predictions, 2), axis=1)

        is_anomalous = mse > self.threshold
        anomaly_score = (mse / self.threshold) * 50  # Scale to 0-100

        return {
            'is_anomalous': bool(is_anomalous[0] if isinstance(is_anomalous, np.ndarray) else is_anomalous),
            'anomaly_score': min(100, round(float(anomaly_score[0] if isinstance(anomaly_score, np.ndarray) else anomaly_score), 2)),
            'reconstruction_error': round(float(mse[0] if isinstance(mse, np.ndarray) else mse), 4)
        }
