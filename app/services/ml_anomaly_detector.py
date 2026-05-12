import numpy as np
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
import pickle
import os
from app.services.baseline import get_baseline
from app.services.time_window import get_recent_logs

DB_NAME = "usip.db"
MODEL_DIR = "app/models"
MODEL_PATH = os.path.join(MODEL_DIR, "anomaly_detector.pkl")
SCALER_PATH = os.path.join(MODEL_DIR, "feature_scaler.pkl")

class MLAnomalyDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.feature_names = [
            'request_count', 'unique_endpoints', 'endpoint_diversity',
            'avg_request_interval', 'request_velocity', 'entropy_score',
            'hour_of_day', 'day_of_week', 'baseline_deviation'
        ]
        self._ensure_model_dir()
        self._load_or_create_model()
    
    def _ensure_model_dir(self):
        """Ensure model directory exists"""
        if not os.path.exists(MODEL_DIR):
            os.makedirs(MODEL_DIR)
    
    def _load_or_create_model(self):
        """Load existing model or create new one"""
        try:
            if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH):
                with open(MODEL_PATH, 'rb') as f:
                    self.model = pickle.load(f)
                with open(SCALER_PATH, 'rb') as f:
                    self.scaler = pickle.load(f)
            else:
                self._create_new_model()
        except Exception as e:
            print(f"Error loading model, creating new one: {e}")
            self._create_new_model()
    
    def _create_new_model(self):
        """Create new ML models"""
        self.model = IsolationForest(
            contamination=0.1,  # Expected anomaly rate
            random_state=42,
            n_estimators=100
        )
        self.scaler = StandardScaler()
    
    def _extract_features(self, ip_logs, ip):
        """Extract features for ML analysis"""
        if not ip_logs:
            return np.zeros(len(self.feature_names))
        
        features = []
        
        # Basic request metrics
        request_count = len(ip_logs)
        features.append(request_count)
        
        # Endpoint diversity
        endpoints = [log[1] for log in ip_logs]
        unique_endpoints = len(set(endpoints))
        features.append(unique_endpoints)
        
        # Endpoint diversity ratio
        endpoint_diversity = unique_endpoints / request_count if request_count > 0 else 0
        features.append(endpoint_diversity)
        
        # Temporal features
        timestamps = [log[2] for log in ip_logs if len(log) > 2]
        if len(timestamps) > 1:
            # Convert to datetime if needed
            if isinstance(timestamps[0], str):
                timestamps = [datetime.fromisoformat(ts.replace('Z', '+00:00')) for ts in timestamps]
            
            # Calculate intervals
            intervals = []
            for i in range(1, len(timestamps)):
                interval = (timestamps[i] - timestamps[i-1]).total_seconds()
                intervals.append(interval)
            
            avg_interval = np.mean(intervals) if intervals else 0
            features.append(avg_interval)
            
            # Request velocity (requests per second)
            time_span = (max(timestamps) - min(timestamps)).total_seconds()
            velocity = request_count / time_span if time_span > 0 else 0
            features.append(velocity)
        else:
            features.extend([0, 0])
        
        # Entropy score
        endpoint_counts = Counter(endpoints)
        entropy = 0
        if request_count > 0:
            for count in endpoint_counts.values():
                probability = count / request_count
                if probability > 0:
                    entropy -= probability * np.log2(probability)
        features.append(entropy)
        
        # Temporal patterns
        if timestamps:
            current_time = timestamps[0] if isinstance(timestamps[0], datetime) else datetime.fromisoformat(timestamps[0].replace('Z', '+00:00'))
            features.append(current_time.hour)
            features.append(current_time.weekday())
        else:
            features.extend([0, 0])
        
        # Baseline deviation
        baseline = get_baseline(ip)
        if baseline["samples"] > 2 and baseline["avg_requests"] > 0:
            deviation = abs(request_count - baseline["avg_requests"]) / baseline["avg_requests"]
            features.append(deviation)
        else:
            features.append(0)
        
        return np.array(features)
    
    def _get_training_data(self, days_back=7):
        """Get historical data for training"""
        cutoff_date = datetime.now() - timedelta(days=days_back)
        
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT ip, endpoint, timestamp 
            FROM logs 
            WHERE timestamp >= ?
            ORDER BY timestamp
        """, (cutoff_date,))
        
        rows = cursor.fetchall()
        conn.close()
        
        # Group by IP and create feature vectors
        ip_logs = defaultdict(list)
        for row in rows:
            ip_logs[row[0]].append(row)
        
        training_features = []
        for ip, logs in ip_logs.items():
            if len(logs) >= 3:  # Minimum samples for meaningful analysis
                features = self._extract_features(logs, ip)
                training_features.append(features)
        
        return np.array(training_features) if training_features else np.array([])
    
    def train_model(self, force_retrain=False):
        """Train the anomaly detection model"""
        if not force_retrain and self.model is not None:
            return True
        
        training_data = self._get_training_data()
        
        if len(training_data) < 10:  # Minimum samples for training
            return False
        
        # Scale features
        self.scaler.fit(training_data)
        scaled_data = self.scaler.transform(training_data)
        
        # Train model
        self.model.fit(scaled_data)
        
        # Save models
        try:
            with open(MODEL_PATH, 'wb') as f:
                pickle.dump(self.model, f)
            with open(SCALER_PATH, 'wb') as f:
                pickle.dump(self.scaler, f)
            return True
        except Exception as e:
            print(f"Error saving models: {e}")
            return False
    
    def detect_anomalies(self, ip_logs, ip):
        """Detect anomalies using ML model"""
        if self.model is None or self.scaler is None:
            return {"is_anomaly": False, "confidence": 0, "reason": "Model not trained"}
        
        features = self._extract_features(ip_logs, ip)
        features_reshaped = features.reshape(1, -1)
        
        # Scale features
        try:
            scaled_features = self.scaler.transform(features_reshaped)
        except:
            return {"is_anomaly": False, "confidence": 0, "reason": "Feature scaling failed"}
        
        # Predict anomaly
        anomaly_score = self.model.decision_function(scaled_features)[0]
        is_anomaly = self.model.predict(scaled_features)[0] == -1
        
        # Calculate confidence (lower decision function = higher anomaly confidence)
        confidence = max(0, min(100, (1 - (anomaly_score + 0.5)) * 100))
        
        # Feature importance analysis
        feature_contributions = self._analyze_feature_contributions(features)
        
        return {
            "is_anomaly": is_anomaly,
            "confidence": round(confidence, 2),
            "anomaly_score": round(anomaly_score, 4),
            "feature_contributions": feature_contributions,
            "reason": self._get_anomaly_reason(feature_contributions)
        }
    
    def _analyze_feature_contributions(self, features):
        """Analyze which features contribute most to anomaly detection"""
        baseline_features = np.array([
            5,    # request_count
            3,    # unique_endpoints
            0.6,  # endpoint_diversity
            2.0,  # avg_request_interval
            0.5,  # request_velocity
            1.5,  # entropy_score
            12,   # hour_of_day
            3,    # day_of_week
            0.2   # baseline_deviation
        ])
        
        # Calculate relative deviation from baseline
        contributions = {}
        for i, name in enumerate(self.feature_names):
            if baseline_features[i] != 0:
                deviation = abs(features[i] - baseline_features[i]) / baseline_features[i]
                contributions[name] = round(deviation * 100, 2)
            else:
                contributions[name] = round(features[i] * 100, 2)
        
        return contributions
    
    def _get_anomaly_reason(self, contributions):
        """Generate human-readable anomaly reason"""
        if not contributions:
            return "Unable to determine anomaly reason"
        
        # Find top contributing features
        sorted_contributions = sorted(contributions.items(), key=lambda x: x[1], reverse=True)
        top_features = sorted_contributions[:3]
        
        reasons = []
        for feature, contribution in top_features:
            if contribution > 50:
                if "request_count" in feature:
                    reasons.append("Unusual request volume")
                elif "endpoint" in feature:
                    reasons.append("Abnormal endpoint access pattern")
                elif "velocity" in feature:
                    reasons.append("Unusual request velocity")
                elif "entropy" in feature:
                    reasons.append("Bot-like behavior detected")
                elif "baseline" in feature:
                    reasons.append("Significant deviation from normal behavior")
                else:
                    reasons.append(f"Anomalous {feature.replace('_', ' ')}")
        
        return "; ".join(reasons) if reasons else "Multiple anomalous patterns detected"
    
    def get_model_stats(self):
        """Get model statistics"""
        training_data = self._get_training_data(days_back=1)
        
        return {
            "model_trained": self.model is not None,
            "scaler_trained": self.scaler is not None,
            "training_samples": len(training_data),
            "feature_count": len(self.feature_names),
            "model_path": MODEL_PATH,
            "last_training": datetime.now().isoformat() if os.path.exists(MODEL_PATH) else None
        }

# Global instance
detector = MLAnomalyDetector()

def detect_ml_anomalies(ip_logs, ip):
    """Convenience function for ML anomaly detection"""
    return detector.detect_anomalies(ip_logs, ip)

def train_anomaly_detector(force_retrain=False):
    """Train the anomaly detection model"""
    return detector.train_model(force_retrain)

def get_detector_stats():
    """Get detector statistics"""
    return detector.get_model_stats()
