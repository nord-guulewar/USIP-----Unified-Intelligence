import sqlite3
import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Dict, List, Tuple, Optional, Set
import geoip2.database
import geoip2.errors
from urllib.parse import urlparse
import hashlib

from app.services.time_window import get_recent_logs
from app.services.baseline import get_baseline
from app.services.risk_model import calculate_time_risk

DB_NAME = "usip.db"

class MultiDimensionalCorrelation:
    def __init__(self, geoip_db_path=None):
        self.geoip_reader = None
        if geoip_db_path and geoip_db_path.exists():
            try:
                self.geoip_reader = geoip2.database.Reader(str(geoip_db_path))
            except Exception as e:
                print(f"Warning: Could not load GeoIP database: {e}")
        
        # User agent parsing patterns
        self.ua_patterns = {
            'bot': re.compile(r'(bot|crawler|spider|scraper)', re.IGNORECASE),
            'browser': re.compile(r'(chrome|firefox|safari|edge)', re.IGNORECASE),
            'mobile': re.compile(r'(mobile|android|iphone|ipad)', re.IGNORECASE),
            'script': re.compile(r'(python|curl|wget|requests)', re.IGNORECASE)
        }
        
        # Risk scoring weights for different dimensions
        self.dimension_weights = {
            'ip_reputation': 0.25,
            'geo_anomaly': 0.20,
            'ua_anomaly': 0.15,
            'temporal_pattern': 0.15,
            'behavioral_pattern': 0.15,
            'network_pattern': 0.10
        }
    
    def extract_geo_location(self, ip: str) -> Dict[str, str]:
        """Extract geographical information from IP address"""
        if not self.geoip_reader:
            return self._fallback_geo_lookup(ip)
        
        try:
            response = self.geoip_reader.city(ip)
            return {
                'country': response.country.name or 'Unknown',
                'country_code': response.country.iso_code or 'XX',
                'city': response.city.name or 'Unknown',
                'latitude': float(response.location.latitude) if response.location.latitude else 0.0,
                'longitude': float(response.location.longitude) if response.location.longitude else 0.0,
                'timezone': response.location.time_zone or 'Unknown'
            }
        except geoip2.errors.AddressNotFoundError:
            return self._fallback_geo_lookup(ip)
        except Exception as e:
            print(f"GeoIP lookup error for {ip}: {e}")
            return self._fallback_geo_lookup(ip)
    
    def _fallback_geo_lookup(self, ip: str) -> Dict[str, str]:
        """Fallback geo lookup using simple IP ranges"""
        # This is a simplified fallback - in production, use a proper GeoIP service
        if ip.startswith(('192.168.', '10.', '172.')):
            return {'country': 'Private', 'country_code': 'PV', 'city': 'Internal'}
        elif ip.startswith('127.'):
            return {'country': 'Localhost', 'country_code': 'LO', 'city': 'Local'}
        else:
            return {'country': 'Unknown', 'country_code': 'XX', 'city': 'Unknown'}
    
    def parse_user_agent(self, user_agent: str) -> Dict[str, str]:
        """Parse user agent string and extract characteristics"""
        if not user_agent:
            return {'type': 'unknown', 'browser': 'unknown', 'os': 'unknown'}
        
        parsed = {
            'type': 'unknown',
            'browser': 'unknown',
            'os': 'unknown',
            'is_bot': False,
            'is_mobile': False,
            'is_script': False
        }
        
        # Detect type
        if self.ua_patterns['bot'].search(user_agent):
            parsed['type'] = 'bot'
            parsed['is_bot'] = True
        elif self.ua_patterns['script'].search(user_agent):
            parsed['type'] = 'script'
            parsed['is_script'] = True
        elif self.ua_patterns['mobile'].search(user_agent):
            parsed['type'] = 'mobile'
            parsed['is_mobile'] = True
        elif self.ua_patterns['browser'].search(user_agent):
            parsed['type'] = 'browser'
        
        # Extract browser
        browser_match = re.search(r'(Chrome|Firefox|Safari|Edge|Opera)[/\\s]([\\d.]+)', user_agent, re.IGNORECASE)
        if browser_match:
            parsed['browser'] = f"{browser_match.group(1)} {browser_match.group(2)}"
        
        # Extract OS
        os_match = re.search(r'(Windows|Mac|Linux|Android|iOS)[/\\s]?([\\d.]+)?', user_agent, re.IGNORECASE)
        if os_match:
            parsed['os'] = f"{os_match.group(1)} {os_match.group(2) or ''}".strip()
        
        return parsed
    
    def analyze_ip_reputation(self, ip: str, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze IP reputation based on historical behavior"""
        baseline = get_baseline(ip)
        
        reputation_score = 50  # Neutral starting point
        factors = []
        
        # Request volume analysis
        if baseline['samples'] > 10:
            if baseline['avg_requests'] > 100:
                reputation_score -= 30
                factors.append("High request volume")
            elif baseline['avg_requests'] < 5:
                reputation_score += 10
                factors.append("Low request volume")
        
        # Endpoint diversity analysis
        if baseline.get('endpoint_diversity', 0) > 0.8:
            reputation_score -= 20
            factors.append("High endpoint diversity (possible scanner)")
        elif baseline.get('endpoint_diversity', 0) < 0.2:
            reputation_score += 10
            factors.append("Low endpoint diversity (normal user)")
        
        # Temporal pattern analysis
        if baseline.get('hourly_patterns'):
            # Check for unusual time patterns
            total_requests = sum(baseline['hourly_patterns'].values())
            night_requests = sum(baseline['hourly_patterns'][h] for h in range(0, 6))
            night_ratio = night_requests / total_requests if total_requests > 0 else 0
            
            if night_ratio > 0.5:
                reputation_score -= 15
                factors.append("High activity during night hours")
        
        # Geo consistency
        if baseline.get('geo_data') and len(baseline['geo_data']) > 1:
            reputation_score -= 25
            factors.append("Multiple geographic locations")
        
        return {
            'score': max(0, min(100, reputation_score)),
            'factors': factors,
            'samples': baseline['samples'],
            'avg_requests': baseline['avg_requests']
        }
    
    def analyze_geo_anomaly(self, ip: str, current_geo: Dict, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze geographical anomalies"""
        baseline = get_baseline(ip)
        baseline_geo = baseline.get('geo_data', {})
        
        anomaly_score = 0
        reasons = []
        
        if not baseline_geo:
            # No baseline data
            return {'score': 0, 'reasons': ['No baseline geo data'], 'is_anomaly': False}
        
        # Check if current location matches baseline
        current_country = current_geo.get('country_code', 'XX')
        baseline_countries = list(baseline_geo.keys())
        
        if current_country not in baseline_countries:
            anomaly_score += 60
            reasons.append(f"New country: {current_geo.get('country', 'Unknown')}")
        
        # Check for rapid location changes
        if len(baseline_countries) > 3:
            anomaly_score += 40
            reasons.append("Multiple countries observed")
        
        # Check for impossible travel
        recent_logs = [log for log in logs if len(log) > 2][:10]
        if len(recent_logs) >= 2:
            # This would require timestamped geo data - simplified for now
            pass
        
        is_anomaly = anomaly_score > 50
        
        return {
            'score': anomaly_score,
            'reasons': reasons,
            'is_anomaly': is_anomaly,
            'current_location': current_geo,
            'baseline_locations': baseline_countries
        }
    
    def analyze_ua_anomaly(self, ip: str, current_ua: Dict, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze user agent anomalies"""
        baseline = get_baseline(ip)
        baseline_uas = baseline.get('user_agents', {})
        
        anomaly_score = 0
        reasons = []
        
        # Check for bot/script user agents
        if current_ua.get('is_bot'):
            anomaly_score += 40
            reasons.append("Bot user agent detected")
        
        if current_ua.get('is_script'):
            anomaly_score += 50
            reasons.append("Script/automation tool detected")
        
        # Check for user agent consistency
        if baseline_uas:
            # Extract user agent types from baseline
            ua_types = set()
            for ua_string in baseline_uas.keys():
                parsed_ua = self.parse_user_agent(ua_string)
                ua_types.add(parsed_ua.get('type', 'unknown'))
            
            current_type = current_ua.get('type', 'unknown')
            if current_type not in ua_types and len(ua_types) > 0:
                anomaly_score += 30
                reasons.append(f"New user agent type: {current_type}")
        
        # Check for user agent rotation
        if len(baseline_uas) > 5:
            anomaly_score += 35
            reasons.append("Multiple user agents observed")
        
        is_anomaly = anomaly_score > 40
        
        return {
            'score': anomaly_score,
            'reasons': reasons,
            'is_anomaly': is_anomaly,
            'current_ua': current_ua,
            'ua_diversity': len(baseline_uas)
        }
    
    def analyze_temporal_pattern(self, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze temporal patterns in requests"""
        if not logs:
            return {'score': 0, 'patterns': [], 'anomalies': []}
        
        timestamps = [log[2] for log in logs if len(log) > 2]
        if len(timestamps) < 2:
            return {'score': 0, 'patterns': [], 'anomalies': []}
        
        # Convert to datetime if needed
        if isinstance(timestamps[0], str):
            timestamps = [datetime.fromisoformat(ts.replace('Z', '+00:00')) for ts in timestamps]
        
        patterns = []
        anomalies = []
        anomaly_score = 0
        
        # Hourly distribution
        hourly_counts = Counter(ts.hour for ts in timestamps)
        peak_hour = hourly_counts.most_common(1)[0][0] if hourly_counts else 0
        patterns.append(f"Peak activity at hour {peak_hour}")
        
        # Request intervals
        intervals = []
        for i in range(1, len(timestamps)):
            interval = (timestamps[i] - timestamps[i-1]).total_seconds()
            intervals.append(interval)
        
        if intervals:
            avg_interval = sum(intervals) / len(intervals)
            patterns.append(f"Average interval: {avg_interval:.2f}s")
            
            # Check for regular intervals (bot-like)
            if len(intervals) > 5:
                interval_std = (sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)) ** 0.5
                cv = interval_std / avg_interval if avg_interval > 0 else 0
                
                if cv < 0.1:
                    anomaly_score += 40
                    anomalies.append("Highly regular intervals (possible bot)")
        
        # Burst detection
        if len(timestamps) > 10:
            # Check for bursts of activity
            for i in range(len(timestamps) - 5):
                window = timestamps[i:i+6]
                if (window[-1] - window[0]).total_seconds() < 10:  # 6 requests in < 10 seconds
                    anomaly_score += 30
                    anomalies.append("Request burst detected")
                    break
        
        return {
            'score': anomaly_score,
            'patterns': patterns,
            'anomalies': anomalies,
            'hourly_distribution': dict(hourly_counts),
            'avg_interval': avg_interval if intervals else 0
        }
    
    def analyze_behavioral_pattern(self, ip: str, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze behavioral patterns"""
        if not logs:
            return {'score': 0, 'patterns': [], 'risks': []}
        
        endpoints = [log[1] for log in logs if len(log) > 1]
        endpoint_counts = Counter(endpoints)
        
        patterns = []
        risks = []
        risk_score = 0
        
        # Endpoint access patterns
        unique_endpoints = len(endpoint_counts)
        total_requests = len(endpoints)
        
        if unique_endpoints == 1:
            patterns.append(f"Single endpoint access: {endpoints[0]}")
            if total_requests > 20:
                risk_score += 30
                risks.append("Excessive single endpoint access")
        elif unique_endpoints > total_requests * 0.8:
            patterns.append("High endpoint diversity")
            if unique_endpoints > 50:
                risk_score += 40
                risks.append("Possible scanning behavior")
        
        # Sensitive endpoint access
        sensitive_endpoints = ['/admin', '/api/admin', '/delete', '/remove', '/config']
        sensitive_access = sum(endpoint_counts.get(ep, 0) for ep in sensitive_endpoints)
        
        if sensitive_access > 0:
            patterns.append(f"Sensitive endpoint access: {sensitive_access} times")
            risk_score += sensitive_access * 20
            risks.append("Access to sensitive endpoints")
        
        # Sequential patterns
        if len(endpoints) > 5:
            # Check for sequential access patterns
            sequential_patterns = []
            for i in range(len(endpoints) - 2):
                pattern = tuple(endpoints[i:i+3])
                sequential_patterns.append(pattern)
            
            pattern_counts = Counter(sequential_patterns)
            common_patterns = pattern_counts.most_common(3)
            
            for pattern, count in common_patterns:
                if count > 2:
                    patterns.append(f"Repeated pattern: {' -> '.join(pattern)}")
        
        return {
            'score': risk_score,
            'patterns': patterns,
            'risks': risks,
            'unique_endpoints': unique_endpoints,
            'sensitive_access': sensitive_access,
            'endpoint_distribution': dict(endpoint_counts.most_common(10))
        }
    
    def analyze_network_pattern(self, ip: str, logs: List[Tuple]) -> Dict[str, any]:
        """Analyze network-level patterns"""
        # This would typically involve more sophisticated network analysis
        # For now, we'll implement basic IP-based analysis
        
        risk_score = 0
        patterns = []
        
        # Check for private vs public IP
        if ip.startswith(('192.168.', '10.', '172.')):
            patterns.append("Private IP address")
            risk_score -= 10  # Lower risk for internal IPs
        elif ip.startswith('127.'):
            patterns.append("Localhost access")
            risk_score -= 20
        else:
            patterns.append("Public IP address")
        
        # Basic IP reputation (simplified)
        # In production, integrate with threat intelligence feeds
        suspicious_subnets = ['198.51.100.', '203.0.113.']  # Example test networks
        for subnet in suspicious_subnets:
            if ip.startswith(subnet):
                risk_score += 50
                patterns.append(f"Suspicious subnet: {subnet}")
                break
        
        return {
            'score': max(0, risk_score),
            'patterns': patterns,
            'ip_type': 'private' if ip.startswith(('192.168.', '10.', '172.', '127.')) else 'public'
        }
    
    def correlate_multidimensional(self, time_window_seconds=60) -> List[Dict]:
        """Perform multi-dimensional correlation analysis"""
        logs = get_recent_logs(time_window_seconds)
        
        if not logs:
            return []
        
        # Group logs by IP
        ip_logs = defaultdict(list)
        for log in logs:
            if len(log) >= 3:
                ip, endpoint, timestamp = log[0], log[1], log[2]
                user_agent = log[3] if len(log) > 3 else None
                ip_logs[ip].append(log)
        
        results = []
        
        for ip, logs_for_ip in ip_logs.items():
            if len(logs_for_ip) < 3:
                continue
            
            # Extract additional context
            user_agent = logs_for_ip[0][3] if len(logs_for_ip[0]) > 3 else None
            geo_data = self.extract_geo_location(ip)
            parsed_ua = self.parse_user_agent(user_agent) if user_agent else {}
            
            # Perform multi-dimensional analysis
            dimensions = {}
            
            # 1. IP Reputation
            dimensions['ip_reputation'] = self.analyze_ip_reputation(ip, logs_for_ip)
            
            # 2. Geo Anomaly
            dimensions['geo_anomaly'] = self.analyze_geo_anomaly(ip, geo_data, logs_for_ip)
            
            # 3. User Agent Anomaly
            dimensions['ua_anomaly'] = self.analyze_ua_anomaly(ip, parsed_ua, logs_for_ip)
            
            # 4. Temporal Pattern
            dimensions['temporal_pattern'] = self.analyze_temporal_pattern(logs_for_ip)
            
            # 5. Behavioral Pattern
            dimensions['behavioral_pattern'] = self.analyze_behavioral_pattern(ip, logs_for_ip)
            
            # 6. Network Pattern
            dimensions['network_pattern'] = self.analyze_network_pattern(ip, logs_for_ip)
            
            # Calculate weighted risk score
            total_risk = 0
            for dim_name, weight in self.dimension_weights.items():
                dim_score = dimensions.get(dim_name, {}).get('score', 0)
                total_risk += dim_score * weight
            
            # Gather all reasons
            all_reasons = []
            for dim_data in dimensions.values():
                reasons = dim_data.get('reasons', []) or dim_data.get('risks', []) or dim_data.get('anomalies', [])
                all_reasons.extend(reasons)
            
            result = {
                'ip': ip,
                'risk_score': round(total_risk, 2),
                'dimensions': dimensions,
                'reasons': all_reasons,
                'geo_location': geo_data,
                'user_agent': parsed_ua,
                'request_count': len(logs_for_ip),
                'analysis_timestamp': datetime.now().isoformat(),
                'time_window': time_window_seconds
            }
            
            results.append(result)
        
        # Sort by risk score
        results.sort(key=lambda x: x['risk_score'], reverse=True)
        
        return results

# Global instance
multidimensional_engine = MultiDimensionalCorrelation()

def correlate_multidimensional(time_window_seconds=60):
    """Perform multi-dimensional correlation analysis"""
    return multidimensional_engine.correlate_multidimensional(time_window_seconds)

def get_geo_location(ip: str):
    """Get geographical location for IP"""
    return multidimensional_engine.extract_geo_location(ip)

def parse_user_agent(user_agent: str):
    """Parse user agent string"""
    return multidimensional_engine.parse_user_agent(user_agent)
