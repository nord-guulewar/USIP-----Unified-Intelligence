import numpy as np
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from app.services.baseline import get_baseline
from scipy import stats
import math

def calculate_time_risk(ip_logs, ip):
    risk = 0
    reasons = []
    risk_factors = {}

    if not ip_logs:
        return {"risk_score": 0, "reasons": [], "factors": {}}

    # Basic metrics
    request_count = len(ip_logs)
    endpoints = [log[1] for log in ip_logs]
    timestamps = [log[2] for log in ip_logs if len(log) > 2]
    
    # Get baseline for comparison
    baseline = get_baseline(ip)
    
    # 1. Frequency Analysis (Weight: 25%)
    frequency_risk = calculate_frequency_risk(request_count, baseline)
    risk += frequency_risk * 0.25
    if frequency_risk > 30:
        reasons.append("Unusual request frequency")
    risk_factors["frequency"] = frequency_risk
    
    # 2. Pattern Analysis (Weight: 20%)
    pattern_risk = calculate_pattern_risk(endpoints, request_count)
    risk += pattern_risk * 0.20
    if pattern_risk > 40:
        reasons.append("Suspicious access patterns")
    risk_factors["pattern"] = pattern_risk
    
    # 3. Temporal Analysis (Weight: 20%)
    temporal_risk = calculate_temporal_risk(timestamps)
    risk += temporal_risk * 0.20
    if temporal_risk > 35:
        reasons.append("Abnormal timing patterns")
    risk_factors["temporal"] = temporal_risk
    
    # 4. Endpoint Risk Scoring (Weight: 15%)
    endpoint_risk = calculate_endpoint_risk(endpoints)
    risk += endpoint_risk * 0.15
    if endpoint_risk > 50:
        reasons.append("High-risk endpoint access")
    risk_factors["endpoint"] = endpoint_risk
    
    # 5. Velocity Analysis (Weight: 10%)
    velocity_risk = calculate_velocity_risk(ip_logs)
    risk += velocity_risk * 0.10
    if velocity_risk > 40:
        reasons.append("Rapid request velocity")
    risk_factors["velocity"] = velocity_risk
    
    # 6. Entropy Analysis (Weight: 10%)
    entropy_risk = calculate_entropy_risk(endpoints)
    risk += entropy_risk * 0.10
    if entropy_risk > 45:
        reasons.append("Low entropy (bot-like behavior)")
    risk_factors["entropy"] = entropy_risk
    
    # Apply statistical normalization
    final_risk = min(100, max(0, risk))
    
    return {
        "risk_score": round(final_risk, 2),
        "reasons": reasons,
        "factors": risk_factors,
        "request_count": request_count,
        "unique_endpoints": len(set(endpoints)),
        "analysis_timestamp": datetime.now().isoformat()
    }

def calculate_frequency_risk(request_count, baseline):
    """Calculate risk based on request frequency deviation from baseline"""
    if baseline["samples"] < 3:
        # Insufficient baseline data, use absolute thresholds
        if request_count > 50:
            return 80
        elif request_count > 25:
            return 60
        elif request_count > 15:
            return 40
        elif request_count > 8:
            return 20
        else:
            return 10
    
    # Statistical deviation from baseline
    if baseline["avg_requests"] > 0:
        deviation_ratio = request_count / baseline["avg_requests"]
        if deviation_ratio > 5:
            return 90
        elif deviation_ratio > 3:
            return 70
        elif deviation_ratio > 2:
            return 50
        elif deviation_ratio > 1.5:
            return 30
        else:
            return 10
    
    return 20

def calculate_pattern_risk(endpoints, total_requests):
    """Analyze access patterns for suspicious behavior"""
    if not endpoints:
        return 0
    
    endpoint_counts = Counter(endpoints)
    risk = 0
    
    # Check for brute force patterns
    login_attempts = endpoint_counts.get("/login", 0)
    if login_attempts >= 10:
        risk += 60
    elif login_attempts >= 5:
        risk += 40
    elif login_attempts >= 3:
        risk += 20
    
    # Check for scanning behavior (many different endpoints)
    unique_endpoints = len(endpoint_counts)
    if unique_endpoints > 20:
        risk += 50
    elif unique_endpoints > 10:
        risk += 30
    elif unique_endpoints > 5:
        risk += 15
    
    # Check for repetitive access to same endpoint
    max_count = max(endpoint_counts.values())
    if max_count > total_requests * 0.8:  # 80%+ to same endpoint
        risk += 40
    
    # Check for admin endpoint access
    admin_endpoints = ["/admin", "/api/admin", "/dashboard", "/settings"]
    for admin_ep in admin_endpoints:
        if admin_ep in endpoint_counts:
            risk += 30
            break
    
    return min(100, risk)

def calculate_temporal_risk(timestamps):
    """Analyze timing patterns for automated/bot behavior"""
    if len(timestamps) < 2:
        return 0
    
    # Convert to datetime objects if they're strings
    if isinstance(timestamps[0], str):
        timestamps = [datetime.fromisoformat(ts.replace('Z', '+00:00')) for ts in timestamps]
    
    # Calculate intervals between requests
    intervals = []
    for i in range(1, len(timestamps)):
        interval = (timestamps[i] - timestamps[i-1]).total_seconds()
        intervals.append(interval)
    
    if not intervals:
        return 0
    
    risk = 0
    
    # Check for too regular intervals (bot-like)
    if len(intervals) > 3:
        interval_std = np.std(intervals)
        interval_mean = np.mean(intervals)
        
        if interval_mean > 0:
            coefficient_of_variation = interval_std / interval_mean
            if coefficient_of_variation < 0.1:  # Very regular intervals
                risk += 60
            elif coefficient_of_variation < 0.2:
                risk += 40
    
    # Check for extremely rapid requests
    min_interval = min(intervals)
    if min_interval < 0.1:  # Less than 100ms between requests
        risk += 50
    elif min_interval < 0.5:  # Less than 500ms
        risk += 30
    
    # Check for burst patterns
    if len(intervals) > 5:
        # Look for clusters of very rapid requests
        rapid_requests = sum(1 for interval in intervals if interval < 1.0)
        if rapid_requests > len(intervals) * 0.5:
            risk += 40
    
    return min(100, risk)

def calculate_endpoint_risk(endpoints):
    """Calculate risk based on the sensitivity of accessed endpoints"""
    if not endpoints:
        return 0
    
    # Define risk levels for different endpoint categories
    high_risk_endpoints = ["/admin", "/api/admin", "/delete", "/remove", "/api/delete"]
    medium_risk_endpoints = ["/login", "/register", "/api/auth", "/profile", "/settings"]
    low_risk_endpoints = ["/", "/home", "/about", "/contact", "/static/"]
    
    risk_score = 0
    endpoint_counts = Counter(endpoints)
    
    for endpoint, count in endpoint_counts.items():
        if any(ep in endpoint for ep in high_risk_endpoints):
            risk_score += count * 15
        elif any(ep in endpoint for ep in medium_risk_endpoints):
            risk_score += count * 8
        elif any(ep in endpoint for ep in low_risk_endpoints):
            risk_score += count * 2
        else:
            risk_score += count * 5  # Default risk for unknown endpoints
    
    # Normalize based on total requests
    if endpoints:
        risk_score = (risk_score / len(endpoints)) * 10
    
    return min(100, risk_score)

def calculate_velocity_risk(ip_logs):
    """Calculate risk based on request velocity over time"""
    if len(ip_logs) < 2:
        return 0
    
    # Extract timestamps
    timestamps = [log[2] for log in ip_logs if len(log) > 2]
    if len(timestamps) < 2:
        return 0
    
    # Convert to datetime objects if needed
    if isinstance(timestamps[0], str):
        timestamps = [datetime.fromisoformat(ts.replace('Z', '+00:00')) for ts in timestamps]
    
    # Calculate time span
    time_span = (max(timestamps) - min(timestamps)).total_seconds()
    if time_span <= 0:
        time_span = 1  # Avoid division by zero
    
    # Calculate requests per second
    velocity = len(ip_logs) / time_span
    
    # Risk scoring based on velocity
    if velocity > 10:  # More than 10 requests per second
        return 80
    elif velocity > 5:
        return 60
    elif velocity > 2:
        return 40
    elif velocity > 1:
        return 25
    elif velocity > 0.5:
        return 15
    else:
        return 5

def calculate_entropy_risk(endpoints):
    """Calculate entropy to detect bot-like behavior (low entropy = more bot-like)"""
    if not endpoints:
        return 0
    
    endpoint_counts = Counter(endpoints)
    total_requests = len(endpoints)
    
    # Calculate Shannon entropy
    entropy = 0
    for count in endpoint_counts.values():
        probability = count / total_requests
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    # Low entropy indicates repetitive/bot-like behavior
    # Maximum entropy would be log2(number_of_unique_endpoints)
    max_entropy = math.log2(len(endpoint_counts)) if len(endpoint_counts) > 1 else 0
    
    if max_entropy > 0:
        entropy_ratio = entropy / max_entropy
        # Convert to risk score (lower entropy = higher risk)
        risk_score = (1 - entropy_ratio) * 100
        return risk_score
    
    return 50  # Default risk for single endpoint