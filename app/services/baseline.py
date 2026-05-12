import sqlite3
import json
from datetime import datetime, timedelta
from collections import defaultdict
import statistics

DB_NAME = "usip.db"

from app.core.memory_optimizer import MemoryEfficientCache

# In-memory cache for performance (memory efficient)
BASELINE_CACHE = MemoryEfficientCache(maxlen=500, ttl_seconds=300)  # Reduced from 1000
CACHE_TTL = 300  # 5 minutes


def init_baseline_table():
    """Initialize the baseline tracking table in the database"""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_baselines (
            ip TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            samples INTEGER DEFAULT 0
        )
    """)
    
    conn.commit()
    conn.close()

def update_baseline(ip, count, endpoints=None, user_agent=None, geo_data=None):
    """Update baseline with enhanced metrics"""
    current_time = datetime.now()
    
    # Get existing baseline
    baseline = get_baseline(ip)
    
    # Update basic request metrics
    baseline["samples"] += 1
    baseline["last_seen"] = current_time.isoformat()
    
    # Update request count with exponential moving average
    if baseline["avg_requests"] == 0:
        baseline["avg_requests"] = count
    else:
        alpha = 0.1  # Smoothing factor
        baseline["avg_requests"] = alpha * count + (1 - alpha) * baseline["avg_requests"]
    
    # Update request count statistics
    if "request_counts" not in baseline:
        baseline["request_counts"] = []
    baseline["request_counts"].append(count)
    
    # Keep only last 100 samples for statistics
    if len(baseline["request_counts"]) > 100:
        baseline["request_counts"] = baseline["request_counts"][-100:]
    
    baseline["min_requests"] = min(baseline["request_counts"])
    baseline["max_requests"] = max(baseline["request_counts"])
    baseline["std_requests"] = statistics.stdev(baseline["request_counts"]) if len(baseline["request_counts"]) > 1 else 0
    
    # Update endpoint metrics
    if endpoints:
        if "endpoint_distribution" not in baseline:
            baseline["endpoint_distribution"] = defaultdict(int)
        
        for endpoint in endpoints:
            baseline["endpoint_distribution"][endpoint] += 1
        
        # Calculate endpoint diversity
        total_requests = sum(baseline["endpoint_distribution"].values())
        if total_requests > 0:
            unique_endpoints = len(baseline["endpoint_distribution"])
            baseline["endpoint_diversity"] = unique_endpoints / total_requests
    
    # Update temporal patterns
    if "hourly_patterns" not in baseline:
        baseline["hourly_patterns"] = defaultdict(int)
    
    hour = current_time.hour
    baseline["hourly_patterns"][hour] += 1
    
    # Update daily patterns
    if "daily_patterns" not in baseline:
        baseline["daily_patterns"] = defaultdict(int)
    
    day_of_week = current_time.weekday()
    baseline["daily_patterns"][day_of_week] += 1
    
    # Update user agent patterns
    if user_agent:
        if "user_agents" not in baseline:
            baseline["user_agents"] = defaultdict(int)
        baseline["user_agents"][user_agent] += 1
    
    # Update geo data
    if geo_data:
        if "geo_data" not in baseline:
            baseline["geo_data"] = defaultdict(int)
        
        country = geo_data.get("country", "unknown")
        baseline["geo_data"][country] += 1
    
    # Calculate risk score trend
    if "risk_scores" not in baseline:
        baseline["risk_scores"] = []
    
    # Update cache (memory efficient)
    BASELINE_CACHE.put(ip, {
        'data': baseline,
        'cached_at': current_time
    })
    
    # Persist to database
    save_baseline_to_db(ip, baseline)

def save_baseline_to_db(ip, baseline):
    """Save baseline data to database"""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Convert defaultdicts to regular dicts for JSON serialization
    serializable_baseline = {}
    for key, value in baseline.items():
        if isinstance(value, defaultdict):
            serializable_baseline[key] = dict(value)
        else:
            serializable_baseline[key] = value
    
    cursor.execute("""
        INSERT OR REPLACE INTO ip_baselines (ip, data, last_updated, samples)
        VALUES (?, ?, ?, ?)
    """, (ip, json.dumps(serializable_baseline), datetime.now(), baseline["samples"]))
    
    conn.commit()
    conn.close()

def get_baseline(ip):
    """Get baseline data with caching"""
    current_time = datetime.now()
    
    # Check cache first (memory efficient)
    cached_data = BASELINE_CACHE.get(ip)
    if cached_data:
        return cached_data
    
    # Load from database
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT data FROM ip_baselines WHERE ip = ?", (ip,))
    row = cursor.fetchone()
    conn.close()
    
    if row:
        baseline_data = json.loads(row[0])
        
        # Convert back to defaultdicts where needed
        for key in ["endpoint_distribution", "hourly_patterns", "daily_patterns", "user_agents", "geo_data"]:
            if key in baseline_data and isinstance(baseline_data[key], dict):
                baseline_data[key] = defaultdict(int, baseline_data[key])
        
        # Cache the result
        BASELINE_CACHE.put(ip, baseline_data)
        
        return baseline_data
    
    # Return default baseline if not found
    default_baseline = {
        "avg_requests": 0,
        "samples": 0,
        "min_requests": 0,
        "max_requests": 0,
        "std_requests": 0,
        "endpoint_distribution": defaultdict(int),
        "endpoint_diversity": 0,
        "hourly_patterns": defaultdict(int),
        "daily_patterns": defaultdict(int),
        "user_agents": defaultdict(int),
        "geo_data": defaultdict(int),
        "request_counts": [],
        "risk_scores": []
    }
    
    # Cache the default result
    BASELINE_CACHE.put(ip, default_baseline)
    
    return default_baseline

def get_baseline_statistics():
    """Get overall baseline statistics"""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM ip_baselines")
    total_ips = cursor.fetchone()[0]
    
    cursor.execute("SELECT samples FROM ip_baselines")
    all_samples = cursor.fetchall()
    total_samples = sum(sample[0] for sample in all_samples)
    
    conn.close()
    
    return {
        "total_tracked_ips": total_ips,
        "total_samples": total_samples,
        "cache_size": len(BASELINE_CACHE)
    }

def cleanup_old_baselines(days_old=30):
    """Clean up baselines older than specified days"""
    cutoff_date = datetime.now() - timedelta(days=days_old)
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("DELETE FROM ip_baselines WHERE last_updated < ?", (cutoff_date,))
    deleted_count = cursor.rowcount
    
    conn.commit()
    conn.close()
    
    # Clear cache entries for deleted IPs
    # This is a simple approach - in production you'd want more sophisticated cache invalidation
    BASELINE_CACHE.clear()
    
    return deleted_count