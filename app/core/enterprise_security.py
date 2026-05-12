import hashlib
import hmac
import time
import ipaddress
import re
from typing import Dict, Any, List, Optional, Set
from datetime import datetime, timedelta
from dataclasses import dataclass
import threading

from app.core.logging import get_logger, log_security_event
from app.core.config import get_settings

settings = get_settings()
logger = get_logger("enterprise_security")

@dataclass
class SecurityPolicy:
    """Enterprise security policy configuration"""
    password_min_length: int = 12
    password_require_uppercase: bool = True
    password_require_lowercase: bool = True
    password_require_numbers: bool = True
    password_require_special: bool = True
    password_history_count: int = 5
    session_timeout_minutes: int = 30
    max_login_attempts: int = 5
    lockout_duration_minutes: int = 15
    ip_whitelist: List[str] = None
    ip_blacklist: List[str] = None
    allowed_countries: List[str] = None
    blocked_countries: List[str] = None

class ThreatIntelligence:
    """Threat intelligence integration for enterprise security"""
    
    def __init__(self):
        self.malicious_ips = set()
        self.suspicious_user_agents = set()
        self.known_attack_patterns = {}
        self.threat_feeds = []
        self.last_update = time.time()
        self.update_interval = 3600  # 1 hour
        
        # Initialize known threat patterns
        self._initialize_threat_patterns()
        
        # Start threat feed updates
        self.update_thread = threading.Thread(target=self._threat_update_loop, daemon=True)
        self.update_thread.start()
    
    def _initialize_threat_patterns(self):
        """Initialize known attack patterns"""
        self.known_attack_patterns = {
            'sql_injection': [
                r"union\s+select",
                r"or\s+1\s*=\s*1",
                r"drop\s+table",
                r"insert\s+into",
                r"update\s+set"
            ],
            'xss': [
                r"<script[^>]*>.*?</script>",
                r"javascript:",
                r"onload\s*=",
                r"onerror\s*="
            ],
            'path_traversal': [
                r"\.\./",
                r"\.\.\\",
                r"%2e%2e%2f",
                r"%c0%af"
            ],
            'command_injection': [
                r";\s*cat\s+",
                r";\s*ls\s+",
                r";\s*rm\s+",
                r"`[^`]*`",
                r"\$\(.*\)"
            ]
        }
        
        # Initialize suspicious user agents
        self.suspicious_user_agents.update([
            'sqlmap', 'nikto', 'dirb', 'nmap', 'masscan',
            'burp', 'owasp', 'zap', 'acunetix',
            'python-requests', 'curl', 'wget'
        ])
    
    def _threat_update_loop(self):
        """Update threat intelligence from feeds"""
        while True:
            try:
                self._update_threat_feeds()
                time.sleep(self.update_interval)
            except Exception as e:
                logger.error(f"Threat feed update error: {e}")
                time.sleep(self.update_interval)
    
    def _update_threat_feeds(self):
        """Update threat intelligence from external feeds"""
        # This would integrate with commercial threat feeds in production
        # For now, we'll use a basic implementation
        try:
            # Example: Load from local threat file or API
            self._load_local_threats()
            self.last_update = time.time()
            logger.info("Threat intelligence updated")
        except Exception as e:
            logger.error(f"Failed to update threat feeds: {e}")
    
    def _load_local_threats(self):
        """Load threats from local sources"""
        # In production, this would integrate with:
        # - Commercial threat intelligence feeds
        # - MISP platforms
        # - Internal security teams
        # - Industry ISACs
        pass
    
    def is_malicious_ip(self, ip: str) -> bool:
        """Check if IP is in threat intelligence"""
        try:
            # Check against known malicious IPs
            if ip in self.malicious_ips:
                return True
            
            # Check against known bad ranges
            ip_obj = ipaddress.ip_address(ip)
            for bad_range in self._get_malicious_ranges():
                if ip_obj in ipaddress.ip_network(bad_range):
                    return True
            
            return False
        except Exception:
            return False
    
    def is_suspicious_user_agent(self, user_agent: str) -> bool:
        """Check if user agent is suspicious"""
        if not user_agent:
            return True
        
        user_agent_lower = user_agent.lower()
        
        # Check against known suspicious patterns
        for suspicious_ua in self.suspicious_user_agents:
            if suspicious_ua in user_agent_lower:
                return True
        
        # Check for automated tool patterns
        automated_patterns = [
            r'bot', r'crawler', r'spider', r'scraper',
            r'python', r'curl', r'wget', r'scanner'
        ]
        
        for pattern in automated_patterns:
            if re.search(pattern, user_agent_lower):
                return True
        
        return False
    
    def detect_attack_patterns(self, request_data: Dict[str, Any]) -> List[str]:
        """Detect attack patterns in request"""
        detected_attacks = []
        
        # Extract request components
        url = request_data.get('url', '')
        headers = request_data.get('headers', {})
        body = request_data.get('body', '')
        
        # Check against known attack patterns
        for attack_type, patterns in self.known_attack_patterns.items():
            for pattern in patterns:
                if (re.search(pattern, url, re.IGNORECASE) or
                    re.search(pattern, body, re.IGNORECASE)):
                    detected_attacks.append(attack_type)
                    break
        
        return detected_attacks
    
    def _get_malicious_ranges(self) -> List[str]:
        """Get known malicious IP ranges"""
        # In production, this would come from threat feeds
        return [
            '192.0.2.0/24',  # Test-net
            '203.0.113.0/24',  # Test-net
            # Add actual malicious ranges from threat feeds
        ]

class ComplianceManager:
    """Compliance management for enterprise requirements"""
    
    def __init__(self):
        self.compliance_standards = {
            'SOX': self._get_sox_requirements(),
            'PCI_DSS': self._get_pci_requirements(),
            'HIPAA': self._get_hipaa_requirements(),
            'GDPR': self._get_gdpr_requirements(),
            'ISO27001': self._get_iso27001_requirements()
        }
    
    def _get_sox_requirements(self) -> Dict[str, Any]:
        """Sarbanes-Oxley compliance requirements"""
        return {
            'data_retention_years': 7,
            'access_logging': True,
            'audit_trail': True,
            'segregation_of_duties': True,
            'encryption_at_rest': True,
            'encryption_in_transit': True
        }
    
    def _get_pci_requirements(self) -> Dict[str, Any]:
        """PCI DSS compliance requirements"""
        return {
            'encryption_strength': 'AES-256',
            'tokenization': True,
            'access_control': True,
            'network_monitoring': True,
            'vulnerability_scanning': True,
            'penetration_testing': True
        }
    
    def _get_hipaa_requirements(self) -> Dict[str, Any]:
        """HIPAA compliance requirements"""
        return {
            'phi_protection': True,
            'audit_controls': True,
            'integrity_controls': True,
            'access_authorization': True,
            'transmission_security': True,
            'data_backup': True
        }
    
    def _get_gdpr_requirements(self) -> Dict[str, Any]:
        """GDPR compliance requirements"""
        return {
            'data_minimization': True,
            'consent_management': True,
            'data_portability': True,
            'right_to_erasure': True,
            'privacy_by_design': True,
            'breach_notification': True
        }
    
    def _get_iso27001_requirements(self) -> Dict[str, Any]:
        """ISO 27001 compliance requirements"""
        return {
            'information_security_policy': True,
            'risk_assessment': True,
            'asset_management': True,
            'access_control': True,
            'cryptography': True,
            'incident_management': True
        }
    
    def check_compliance(self, standard: str) -> Dict[str, Any]:
        """Check compliance against specified standard"""
        if standard not in self.compliance_standards:
            return {'error': f'Unknown compliance standard: {standard}'}
        
        requirements = self.compliance_standards[standard]
        compliance_status = {}
        
        for requirement, expected_value in requirements.items():
            if isinstance(expected_value, bool):
                compliance_status[requirement] = self._check_boolean_requirement(requirement)
            else:
                compliance_status[requirement] = self._check_config_requirement(requirement, expected_value)
        
        return {
            'standard': standard,
            'compliance_score': self._calculate_compliance_score(compliance_status),
            'requirements': compliance_status,
            'last_checked': datetime.now().isoformat()
        }
    
    def _check_boolean_requirement(self, requirement: str) -> bool:
        """Check if boolean requirement is met"""
        # Implementation would check actual system configuration
        return True  # Placeholder
    
    def _check_config_requirement(self, requirement: str, expected: Any) -> bool:
        """Check if configuration requirement is met"""
        # Implementation would check actual system configuration
        return True  # Placeholder
    
    def _calculate_compliance_score(self, compliance_status: Dict[str, bool]) -> float:
        """Calculate overall compliance score"""
        if not compliance_status:
            return 0.0
        
        met_requirements = sum(1 for met in compliance_status.values() if met)
        total_requirements = len(compliance_status)
        
        return (met_requirements / total_requirements) * 100

class EnterpriseSecurityManager:
    """Enterprise security management system"""
    
    def __init__(self):
        self.security_policy = SecurityPolicy()
        self.threat_intel = ThreatIntelligence()
        self.compliance_manager = ComplianceManager()
        self.security_events = []
        self.incident_response = IncidentResponseManager()
    
    def enforce_security_policy(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        """Enforce enterprise security policies"""
        violations = []
        
        # Password policy
        if 'password' in user_data:
            password = user_data['password']
            password_violations = self._check_password_policy(password)
            violations.extend(password_violations)
        
        # Session management
        if 'session_duration' in user_data:
            if user_data['session_duration'] > self.security_policy.session_timeout_minutes:
                violations.append("Session duration exceeds policy limit")
        
        return {
            'compliant': len(violations) == 0,
            'violations': violations
        }
    
    def _check_password_policy(self, password: str) -> List[str]:
        """Check password against security policy"""
        violations = []
        
        if len(password) < self.security_policy.password_min_length:
            violations.append(f"Password must be at least {self.security_policy.password_min_length} characters")
        
        if self.security_policy.password_require_uppercase and not re.search(r'[A-Z]', password):
            violations.append("Password must contain uppercase letters")
        
        if self.security_policy.password_require_lowercase and not re.search(r'[a-z]', password):
            violations.append("Password must contain lowercase letters")
        
        if self.security_policy.password_require_numbers and not re.search(r'\d', password):
            violations.append("Password must contain numbers")
        
        if self.security_policy.password_require_special and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            violations.append("Password must contain special characters")
        
        return violations
    
    def assess_threat_level(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Assess threat level of incoming request"""
        threat_score = 0
        threat_factors = []
        
        # IP reputation check
        ip = request_data.get('ip', '')
        if self.threat_intel.is_malicious_ip(ip):
            threat_score += 50
            threat_factors.append("Malicious IP detected")
        
        # User agent analysis
        user_agent = request_data.get('user_agent', '')
        if self.threat_intel.is_suspicious_user_agent(user_agent):
            threat_score += 20
            threat_factors.append("Suspicious user agent")
        
        # Attack pattern detection
        attacks = self.threat_intel.detect_attack_patterns(request_data)
        if attacks:
            threat_score += 30 * len(attacks)
            threat_factors.extend([f"Attack pattern: {attack}" for attack in attacks])
        
        # Determine threat level
        if threat_score >= 70:
            threat_level = "CRITICAL"
        elif threat_score >= 50:
            threat_level = "HIGH"
        elif threat_score >= 30:
            threat_level = "MEDIUM"
        elif threat_score >= 10:
            threat_level = "LOW"
        else:
            threat_level = "MINIMAL"
        
        return {
            'threat_level': threat_level,
            'threat_score': threat_score,
            'threat_factors': threat_factors,
            'recommendations': self._get_security_recommendations(threat_level)
        }
    
    def _get_security_recommendations(self, threat_level: str) -> List[str]:
        """Get security recommendations based on threat level"""
        recommendations = {
            'CRITICAL': [
                "Block IP immediately",
                "Trigger incident response",
                "Escalate to security team",
                "Enable enhanced monitoring"
            ],
            'HIGH': [
                "Increase monitoring frequency",
                "Review session context",
                "Consider temporary block",
                "Notify security team"
            ],
            'MEDIUM': [
                "Log for analysis",
                "Increase alerting sensitivity",
                "Review user behavior",
                "Update threat intelligence"
            ],
            'LOW': [
                "Standard monitoring",
                "Log for trending",
                "Periodic review"
            ],
            'MINIMAL': [
                "Normal processing",
                "Standard logging"
            ]
        }
        
        return recommendations.get(threat_level, [])
    
    def generate_security_report(self) -> Dict[str, Any]:
        """Generate comprehensive security report"""
        return {
            'report_timestamp': datetime.now().isoformat(),
            'threat_intelligence': {
                'malicious_ips_count': len(self.threat_intel.malicious_ips),
                'suspicious_user_agents_count': len(self.threat_intel.suspicious_user_agents),
                'last_update': self.threat_intel.last_update
            },
            'compliance_status': {
                standard: self.compliance_manager.check_compliance(standard)
                for standard in ['SOX', 'PCI_DSS', 'HIPAA', 'GDPR', 'ISO27001']
            },
            'security_events': {
                'total_events': len(self.security_events),
                'recent_events': self.security_events[-100:],  # Last 100 events
                'critical_events': [e for e in self.security_events if e.get('severity') == 'CRITICAL']
            },
            'incident_response': self.incident_response.get_status()
        }

class IncidentResponseManager:
    """Incident response management"""
    
    def __init__(self):
        self.active_incidents = []
        self.incident_history = []
        self.escalation_policies = self._define_escalation_policies()
    
    def _define_escalation_policies(self) -> Dict[str, Any]:
        """Define incident escalation policies"""
        return {
            'CRITICAL': {
                'response_time_minutes': 15,
                'escalation_time_minutes': 30,
                'notification_channels': ['email', 'sms', 'slack'],
                'required_actions': ['immediate_containment', 'forensics', 'notification']
            },
            'HIGH': {
                'response_time_minutes': 60,
                'escalation_time_minutes': 240,
                'notification_channels': ['email', 'slack'],
                'required_actions': ['investigation', 'monitoring', 'documentation']
            },
            'MEDIUM': {
                'response_time_minutes': 240,
                'escalation_time_minutes': 1440,
                'notification_channels': ['email'],
                'required_actions': ['analysis', 'trending', 'reporting']
            },
            'LOW': {
                'response_time_minutes': 1440,
                'escalation_time_minutes': 7200,
                'notification_channels': ['email'],
                'required_actions': ['logging', 'monitoring']
            }
        }
    
    def create_incident(self, incident_data: Dict[str, Any]) -> str:
        """Create new security incident"""
        incident_id = f"INC-{int(time.time())}-{len(self.active_incidents)}"
        
        incident = {
            'id': incident_id,
            'created_at': datetime.now().isoformat(),
            'severity': incident_data.get('severity', 'MEDIUM'),
            'status': 'OPEN',
            'description': incident_data.get('description', ''),
            'affected_assets': incident_data.get('affected_assets', []),
            'assigned_to': None,
            'escalation_level': 0,
            'actions_taken': [],
            'evidence': incident_data.get('evidence', {})
        }
        
        self.active_incidents.append(incident)
        
        # Log incident creation
        log_security_event(
            event_type="incident_created",
            details={
                'incident_id': incident_id,
                'severity': incident['severity'],
                'description': incident['description']
            },
            severity="CRITICAL"
        )
        
        return incident_id
    
    def get_status(self) -> Dict[str, Any]:
        """Get incident response status"""
        return {
            'active_incidents': len(self.active_incidents),
            'critical_incidents': len([i for i in self.active_incidents if i['severity'] == 'CRITICAL']),
            'high_incidents': len([i for i in self.active_incidents if i['severity'] == 'HIGH']),
            'average_resolution_time': self._calculate_average_resolution_time(),
            'escalation_policies': self.escalation_policies
        }
    
    def _calculate_average_resolution_time(self) -> float:
        """Calculate average incident resolution time"""
        if not self.incident_history:
            return 0.0
        
        resolution_times = []
        for incident in self.incident_history:
            if incident.get('resolved_at'):
                created = datetime.fromisoformat(incident['created_at'])
                resolved = datetime.fromisoformat(incident['resolved_at'])
                resolution_times.append((resolved - created).total_seconds() / 3600)  # hours
        
        return sum(resolution_times) / len(resolution_times) if resolution_times else 0.0

# Global enterprise security manager
enterprise_security = EnterpriseSecurityManager()

def get_enterprise_security() -> EnterpriseSecurityManager:
    """Get global enterprise security manager"""
    return enterprise_security

def assess_request_threat(request_data: Dict[str, Any]) -> Dict[str, Any]:
    """Assess threat level of incoming request"""
    return enterprise_security.assess_threat_level(request_data)

def generate_security_report() -> Dict[str, Any]:
    """Generate security report"""
    return enterprise_security.generate_security_report()
