from collections import defaultdict
from app.services.time_window import get_recent_logs
from app.services.risk_model import calculate_time_risk
from app.services.baseline import update_baseline, init_baseline_table
from app.services.ml_anomaly_detector import detect_ml_anomalies, train_anomaly_detector
from datetime import datetime
import sqlite3

# Initialize baseline table on module import
init_baseline_table()


def correlate_and_score(time_window_seconds=60):
    """Enhanced correlation with multi-factor analysis"""
    logs = get_recent_logs(time_window_seconds)
    
    if not logs:
        return []
    
    grouped = defaultdict(list)
    
    # Group logs by IP and extract additional context
    for log in logs:
        if len(log) >= 3:
            ip, endpoint, timestamp = log[0], log[1], log[2]
            # Extract additional context if available
            user_agent = log[3] if len(log) > 3 else None
            geo_data = log[4] if len(log) > 4 else None
            
            grouped[ip].append({
                'ip': ip,
                'endpoint': endpoint,
                'timestamp': timestamp,
                'user_agent': user_agent,
                'geo_data': geo_data
            })
    
    results = []
    
    for ip, ip_logs in grouped.items():
        # Extract data for baseline update
        endpoints = [log['endpoint'] for log in ip_logs]
        user_agent = ip_logs[0].get('user_agent') if ip_logs else None
        geo_data = ip_logs[0].get('geo_data') if ip_logs else None
        
        # Update baseline with enhanced metrics
        update_baseline(ip, len(ip_logs), endpoints, user_agent, geo_data)
        
        # Calculate risk using enhanced model
        # Convert back to tuple format for compatibility with risk model
        log_tuples = [(log['ip'], log['endpoint'], log['timestamp']) for log in ip_logs]
        risk_data = calculate_time_risk(log_tuples, ip)
        
        # Perform ML anomaly detection
        ml_anomaly = detect_ml_anomalies(log_tuples, ip)
        
        # Combine traditional and ML risk scores
        combined_risk_score = combine_risk_scores(risk_data["risk_score"], ml_anomaly)
        
        # Enhance results with additional context
        result = {
            "ip": ip,
            "risk_score": combined_risk_score,
            "traditional_risk": risk_data["risk_score"],
            "ml_risk": ml_anomaly.get("confidence", 0),
            "reasons": risk_data["reasons"],
            "ml_reasons": [ml_anomaly.get("reason", "")] if ml_anomaly.get("is_anomaly") else [],
            "factors": risk_data.get("factors", {}),
            "ml_factors": ml_anomaly.get("feature_contributions", {}),
            "is_ml_anomaly": ml_anomaly.get("is_anomaly", False),
            "ml_confidence": ml_anomaly.get("confidence", 0),
            "request_count": risk_data.get("request_count", len(ip_logs)),
            "unique_endpoints": risk_data.get("unique_endpoints", len(set(endpoints))),
            "analysis_timestamp": risk_data.get("analysis_timestamp", datetime.now().isoformat()),
            "time_window": time_window_seconds
        }
        
        # Add additional context if available
        if user_agent:
            result["user_agent"] = user_agent
        if geo_data:
            result["geo_data"] = geo_data
            
        results.append(result)
    
    # Sort by risk score (highest first)
    results.sort(key=lambda x: x["risk_score"], reverse=True)
    
    return results

def combine_risk_scores(traditional_score, ml_anomaly_data):
    """Combine traditional risk scoring with ML anomaly detection"""
    ml_score = ml_anomaly_data.get("confidence", 0)
    is_anomaly = ml_anomaly_data.get("is_anomaly", False)
    
    if is_anomaly:
        # Weight ML anomaly detection higher
        combined_score = (traditional_score * 0.6) + (ml_score * 0.4)
    else:
        # Traditional scoring gets more weight when no anomaly detected
        combined_score = (traditional_score * 0.8) + (ml_score * 0.2)
    
    return min(100, max(0, combined_score))

def train_correlation_models():
    """Train ML models used in correlation analysis"""
    return train_anomaly_detector(force_retrain=True)

def get_correlation_summary(time_window_seconds=60):
    """Get summary statistics for correlation analysis"""
    results = correlate_and_score(time_window_seconds)
    
    if not results:
        return {
            "total_ips": 0,
            "high_risk_ips": 0,
            "medium_risk_ips": 0,
            "low_risk_ips": 0,
            "avg_risk_score": 0,
            "total_requests": 0
        }
    
    high_risk = sum(1 for r in results if r["risk_score"] >= 70)
    medium_risk = sum(1 for r in results if 40 <= r["risk_score"] < 70)
    low_risk = sum(1 for r in results if r["risk_score"] < 40)
    
    total_requests = sum(r["request_count"] for r in results)
    avg_risk = sum(r["risk_score"] for r in results) / len(results)
    
    return {
        "total_ips": len(results),
        "high_risk_ips": high_risk,
        "medium_risk_ips": medium_risk,
        "low_risk_ips": low_risk,
        "avg_risk_score": round(avg_risk, 2),
        "total_requests": total_requests,
        "time_window": time_window_seconds
    }