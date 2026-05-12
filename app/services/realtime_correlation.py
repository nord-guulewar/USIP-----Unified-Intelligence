import sqlite3
import asyncio
import threading
from datetime import datetime, timedelta
from collections import defaultdict, deque, Counter
from typing import Dict, List, Tuple, Optional
import time
import json

from app.services.correlation import correlate_and_score
from app.services.baseline import get_baseline
from app.services.ml_anomaly_detector import detect_ml_anomalies

DB_NAME = "usip.db"

class RealtimeCorrelationEngine:
    def __init__(self, window_size_seconds=60, correlation_interval=5):
        self.window_size = window_size_seconds
        self.correlation_interval = correlation_interval
        self.is_running = False
        self.correlation_thread = None
        
        from app.core.memory_optimizer import MemoryEfficientDeque

        # Real-time data structures (memory efficient)
        self.active_sessions = defaultdict(MemoryEfficientDeque)  # IP -> deque of recent activities
        self.pattern_cache = {}  # Cache for detected patterns
        self.alert_queue = MemoryEfficientDeque(maxlen=500)  # Recent alerts
        self.correlation_results = {}  # Latest correlation results
        
        # Pattern recognition parameters
        self.min_pattern_samples = 5
        self.pattern_similarity_threshold = 0.8
        
        # Lock for thread safety
        self.lock = threading.Lock()
    
    def start_realtime_correlation(self):
        """Start the real-time correlation engine"""
        if self.is_running:
            return False
        
        self.is_running = True
        self.correlation_thread = threading.Thread(target=self._correlation_loop, daemon=True)
        self.correlation_thread.start()
        return True
    
    def stop_realtime_correlation(self):
        """Stop the real-time correlation engine"""
        self.is_running = False
        if self.correlation_thread:
            self.correlation_thread.join(timeout=10)
        return True
    
    def add_log_entry(self, ip: str, endpoint: str, timestamp: datetime = None, 
                     user_agent: str = None, geo_data: dict = None):
        """Add a new log entry for real-time analysis"""
        if timestamp is None:
            timestamp = datetime.now()
        
        with self.lock:
            # Add to active sessions
            log_entry = {
                'ip': ip,
                'endpoint': endpoint,
                'timestamp': timestamp,
                'user_agent': user_agent,
                'geo_data': geo_data
            }
            
            self.active_sessions[ip].append(log_entry)
            
            # Maintain window size
            cutoff_time = timestamp - timedelta(seconds=self.window_size)
            while (self.active_sessions[ip] and 
                   self.active_sessions[ip][0]['timestamp'] < cutoff_time):
                self.active_sessions[ip].popleft()
            
            # Trigger immediate analysis for high-risk patterns
            if self._should_trigger_immediate_analysis(ip):
                self._perform_immediate_analysis(ip)
    
    def _should_trigger_immediate_analysis(self, ip: str) -> bool:
        """Check if immediate analysis should be triggered"""
        if ip not in self.active_sessions:
            return False
        
        recent_logs = list(self.active_sessions[ip])
        
        # Check for rapid request patterns
        if len(recent_logs) >= 10:
            time_span = (recent_logs[-1]['timestamp'] - recent_logs[0]['timestamp']).total_seconds()
            if time_span < 5:  # 10+ requests in 5 seconds
                return True
        
        # Check for repeated endpoint access
        if len(recent_logs) >= 5:
            endpoints = [log['endpoint'] for log in recent_logs[-5:]]
            if len(set(endpoints)) == 1:  # Same endpoint 5 times
                return True
        
        return False
    
    def _perform_immediate_analysis(self, ip: str):
        """Perform immediate correlation analysis for high-risk patterns"""
        if ip not in self.active_sessions:
            return
        
        logs = list(self.active_sessions[ip])
        if len(logs) < 3:
            return
        
        # Convert to tuple format for compatibility
        log_tuples = [(log['ip'], log['endpoint'], log['timestamp']) for log in logs]
        
        # Perform correlation analysis
        try:
            risk_data = correlate_and_score(time_window_seconds=self.window_size)
            ip_result = next((r for r in risk_data if r['ip'] == ip), None)
            
            if ip_result and ip_result['risk_score'] > 70:
                alert = {
                    'timestamp': datetime.now().isoformat(),
                    'ip': ip,
                    'risk_score': ip_result['risk_score'],
                    'reason': 'Immediate high-risk pattern detected',
                    'details': ip_result,
                    'alert_type': 'immediate'
                }
                self.alert_queue.append(alert)
                
        except Exception as e:
            print(f"Error in immediate analysis: {e}")
    
    def _correlation_loop(self):
        """Main correlation loop running in background thread"""
        while self.is_running:
            try:
                start_time = time.time()
                
                # Perform correlation analysis
                self._perform_correlation_analysis()
                
                # Detect patterns
                self._detect_cross_ip_patterns()
                
                # Clean up old data
                self._cleanup_old_data()
                
                # Sleep for remaining time
                elapsed = time.time() - start_time
                sleep_time = max(0, self.correlation_interval - elapsed)
                time.sleep(sleep_time)
                
            except Exception as e:
                print(f"Error in correlation loop: {e}")
                time.sleep(self.correlation_interval)
    
    def _perform_correlation_analysis(self):
        """Perform correlation analysis on all active sessions"""
        with self.lock:
            current_time = datetime.now()
            
            # Get all IPs with recent activity
            active_ips = list(self.active_sessions.keys())
            
            for ip in active_ips:
                logs = list(self.active_sessions[ip])
                if len(logs) < 3:
                    continue
                
                # Convert to tuple format
                log_tuples = [(log['ip'], log['endpoint'], log['timestamp']) for log in logs]
                
                try:
                    # Perform risk analysis
                    risk_data = correlate_and_score(time_window_seconds=self.window_size)
                    ip_result = next((r for r in risk_data if r['ip'] == ip), None)
                    
                    if ip_result:
                        self.correlation_results[ip] = {
                            'data': ip_result,
                            'last_updated': current_time
                        }
                        
                        # Check for alerts
                        if ip_result['risk_score'] > 60:
                            alert = {
                                'timestamp': current_time.isoformat(),
                                'ip': ip,
                                'risk_score': ip_result['risk_score'],
                                'reason': '; '.join(ip_result.get('reasons', [])),
                                'details': ip_result,
                                'alert_type': 'scheduled'
                            }
                            self.alert_queue.append(alert)
                
                except Exception as e:
                    print(f"Error analyzing IP {ip}: {e}")
    
    def _detect_cross_ip_patterns(self):
        """Detect patterns across multiple IPs"""
        with self.lock:
            # Group IPs by similar behavior patterns
            ip_patterns = {}
            
            for ip, logs in self.active_sessions.items():
                if len(logs) < 5:
                    continue
                
                # Extract pattern features
                pattern = self._extract_pattern_features(logs)
                pattern_key = self._generate_pattern_key(pattern)
                
                if pattern_key not in ip_patterns:
                    ip_patterns[pattern_key] = []
                ip_patterns[pattern_key].append((ip, pattern))
            
            # Check for coordinated attacks
            for pattern_key, ip_list in ip_patterns.items():
                if len(ip_list) >= 3:  # 3+ IPs with similar pattern
                    self._handle_coordinated_pattern(pattern_key, ip_list)
    
    def _extract_pattern_features(self, logs: List[dict]) -> dict:
        """Extract pattern features from logs"""
        if not logs:
            return {}
        
        endpoints = [log['endpoint'] for log in logs]
        timestamps = [log['timestamp'] for log in logs]
        
        # Endpoint pattern
        endpoint_counter = Counter(endpoints)
        most_common_endpoint = endpoint_counter.most_common(1)[0][0] if endpoint_counter else None
        
        # Temporal pattern
        if len(timestamps) > 1:
            intervals = [(timestamps[i] - timestamps[i-1]).total_seconds() 
                        for i in range(1, len(timestamps))]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
        else:
            avg_interval = 0
        
        # Request pattern
        request_rate = len(logs) / 60  # requests per minute
        
        return {
            'most_common_endpoint': most_common_endpoint,
            'avg_interval': avg_interval,
            'request_rate': request_rate,
            'unique_endpoints': len(set(endpoints)),
            'total_requests': len(logs)
        }
    
    def _generate_pattern_key(self, pattern: dict) -> str:
        """Generate a key for pattern grouping"""
        if not pattern:
            return "empty"
        
        # Normalize features for grouping
        endpoint = pattern.get('most_common_endpoint', 'unknown')
        interval_bucket = int(pattern.get('avg_interval', 0) / 10) * 10  # 10-second buckets
        rate_bucket = int(pattern.get('request_rate', 0) / 5) * 5  # 5 req/min buckets
        
        return f"{endpoint}:{interval_bucket}:{rate_bucket}"
    
    def _handle_coordinated_pattern(self, pattern_key: str, ip_list: List[Tuple[str, dict]]):
        """Handle detection of coordinated patterns"""
        ips = [ip for ip, _ in ip_list]
        
        alert = {
            'timestamp': datetime.now().isoformat(),
            'pattern_key': pattern_key,
            'ips': ips,
            'ip_count': len(ips),
            'reason': f'Coordinated activity detected across {len(ips)} IPs',
            'alert_type': 'coordinated'
        }
        
        self.alert_queue.append(alert)
    
    def _cleanup_old_data(self):
        """Clean up old data to prevent memory leaks"""
        cutoff_time = datetime.now() - timedelta(seconds=self.window_size * 2)
        
        with self.lock:
            # Clean up old sessions
            ips_to_remove = []
            for ip, logs in self.active_sessions.items():
                while logs and logs[0]['timestamp'] < cutoff_time:
                    logs.popleft()
                
                if not logs:  # Remove empty sessions
                    ips_to_remove.append(ip)
            
            for ip in ips_to_remove:
                del self.active_sessions[ip]
            
            # Clean up old correlation results
            results_to_remove = []
            for ip, result in self.correlation_results.items():
                if result['last_updated'] < cutoff_time:
                    results_to_remove.append(ip)
            
            for ip in results_to_remove:
                del self.correlation_results[ip]
    
    def get_active_sessions(self) -> Dict[str, List[dict]]:
        """Get current active sessions"""
        with self.lock:
            return {ip: list(logs) for ip, logs in self.active_sessions.items()}
    
    def get_recent_alerts(self, limit: int = 50) -> List[dict]:
        """Get recent alerts"""
        with self.lock:
            return list(self.alert_queue)[-limit:]
    
    def get_correlation_results(self) -> Dict[str, dict]:
        """Get latest correlation results"""
        with self.lock:
            return {ip: result['data'] for ip, result in self.correlation_results.items()}
    
    def get_engine_stats(self) -> dict:
        """Get engine statistics"""
        with self.lock:
            return {
                'is_running': self.is_running,
                'active_sessions': len(self.active_sessions),
                'total_active_requests': sum(len(logs) for logs in self.active_sessions.values()),
                'recent_alerts': len(self.alert_queue),
                'correlation_results': len(self.correlation_results),
                'window_size': self.window_size,
                'correlation_interval': self.correlation_interval
            }

# Global instance
realtime_engine = RealtimeCorrelationEngine()

def start_realtime_engine():
    """Start the real-time correlation engine"""
    return realtime_engine.start_realtime_correlation()

def stop_realtime_engine():
    """Stop the real-time correlation engine"""
    return realtime_engine.stop_realtime_correlation()

def add_realtime_log(ip: str, endpoint: str, timestamp: datetime = None, 
                    user_agent: str = None, geo_data: dict = None):
    """Add a log entry for real-time analysis"""
    realtime_engine.add_log_entry(ip, endpoint, timestamp, user_agent, geo_data)

def get_realtime_stats():
    """Get real-time engine statistics"""
    return realtime_engine.get_engine_stats()

def get_realtime_alerts(limit: int = 50):
    """Get recent real-time alerts"""
    return realtime_engine.get_recent_alerts(limit)

def get_active_sessions():
    """Get current active sessions"""
    return realtime_engine.get_active_sessions()
