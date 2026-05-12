import os
import re
import hashlib
import subprocess
import ast
import json
import time
from typing import Dict, Any, List, Optional, Set
from pathlib import Path
import inspect

from app.core.logging import get_logger, log_security_event
from app.core.config import get_settings

settings = get_settings()
logger = get_logger("security_audit")

class SecurityAuditor:
    """Comprehensive security auditor for backdoors and vulnerabilities"""
    
    def __init__(self):
        self.audit_results = []
        self.suspicious_patterns = self._initialize_suspicious_patterns()
        self.file_hashes = {}  # For integrity checking
        self.process_audit = True
        
    def _initialize_suspicious_patterns(self) -> Dict[str, List[str]]:
        """Initialize patterns that could indicate backdoors"""
        return {
            'suspicious_imports': [
                'eval', 'exec', 'compile', '__import__', 'open', 'file',
                'subprocess', 'os.system', 'commands.getoutput', 'pickle.loads',
                'marshal.loads', 'types.FunctionType', 'base64.b64decode',
                'codecs.decode', 'chr', 'ord', 'globals', 'locals', 'vars'
            ],
            'network_operations': [
                'socket', 'urllib', 'requests', 'http.client', 'ftplib',
                'telnetlib', 'smtplib', 'poplib', 'imaplib',
                'paramiko', 'fabric', 'pexpect'
            ],
            'obfuscation_patterns': [
                'lambda.*:', 'lambda.*exec', 'getattr.*exec', 'setattr.*exec',
                '__import__.*eval', 'eval.*compile', 'exec.*compile',
                'chr.*ord', 'ord.*chr', 'base64.*decode',
                'rot13', 'caesar', 'xor', 'hex', 'bin'
            ],
            'suspicious_strings': [
                'backdoor', 'shell', 'cmd', 'powershell', 'bash',
                'sh', 'cmd.exe', 'powershell.exe', 'wscript',
                'cscript', 'netcat', 'nc', 'socat', 'telnet',
                'reverse_shell', 'bind_shell', 'webshell', 'r57',
                'c99', 'b374k', 'wso', 'webadmin'
            ],
            'crypto_patterns': [
                'AES', 'DES', 'RSA', ' Blowfish', 'Twofish',
                'encrypt', 'decrypt', 'cipher', 'key', 'iv',
                'hashlib', 'hmac', 'pbkdf2', 'scrypt'
            ],
            'timing_attacks': [
                'time.sleep', 'threading.Timer', 'asyncio.sleep',
                'delay', 'timeout', 'wait', 'pause'
            ]
        }
    
    def comprehensive_audit(self) -> Dict[str, Any]:
        """Perform comprehensive security audit"""
        logger.info("Starting comprehensive security audit")
        
        audit_results = {
            'timestamp': time.time(),
            'file_integrity': self.audit_file_integrity(),
            'code_analysis': self.audit_source_code(),
            'network_connections': self.audit_network_connections(),
            'process_audit': self.audit_running_processes(),
            'configuration_audit': self.audit_configuration(),
            'dependency_audit': self.audit_dependencies(),
            'environment_audit': self.audit_environment(),
            'runtime_audit': self.audit_runtime_behavior()
        }
        
        # Calculate overall risk score
        audit_results['overall_risk'] = self._calculate_overall_risk(audit_results)
        audit_results['recommendations'] = self._generate_recommendations(audit_results)
        
        self.audit_results.append(audit_results)
        
        # Log audit completion
        log_security_event(
            event_type="security_audit_completed",
            details=audit_results,
            severity="INFO"
        )
        
        return audit_results
    
    def audit_file_integrity(self) -> Dict[str, Any]:
        """Audit file integrity for unauthorized modifications"""
        results = {
            'suspicious_files': [],
            'modified_files': [],
            'unusual_permissions': [],
            'hidden_files': []
        }
        
        try:
            # Check for suspicious files
            suspicious_extensions = ['.php', '.asp', '.jsp', '.sh', '.py', '.pl', '.rb']
            suspicious_names = ['backdoor', 'shell', 'cmd', 'webshell', 'admin', 'root']
            
            for root, dirs, files in os.walk('.'):
                # Skip hidden directories and common safe directories
                dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['__pycache__', 'node_modules', '.git']]
                
                for file in files:
                    file_path = os.path.join(root, file)
                    
                    # Check for suspicious extensions
                    if any(file.endswith(ext) for ext in suspicious_extensions):
                        results['suspicious_files'].append(file_path)
                    
                    # Check for suspicious names
                    if any(sus_name in file.lower() for sus_name in suspicious_names):
                        results['suspicious_files'].append(file_path)
                    
                    # Check for hidden files
                    if file.startswith('.') and file not in ['.env', '.gitignore', '.dockerignore']:
                        results['hidden_files'].append(file_path)
                    
                    # Check file permissions
                    try:
                        file_stat = os.stat(file_path)
                        if file_stat.st_mode & 0o111:  # Execute permissions for others
                            results['unusual_permissions'].append(file_path)
                    except:
                        pass
            
        except Exception as e:
            logger.error(f"File integrity audit error: {e}")
        
        return results
    
    def audit_source_code(self) -> Dict[str, Any]:
        """Audit source code for backdoors and suspicious patterns"""
        results = {
            'suspicious_imports': [],
            'obfuscated_code': [],
            'hardcoded_secrets': [],
            'suspicious_functions': [],
            'encoded_data': []
        }
        
        try:
            python_files = list(Path('.').rglob('*.py'))
            
            for py_file in python_files:
                if self._should_skip_file(py_file):
                    continue
                
                try:
                    with open(py_file, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    
                    # Check for suspicious imports
                    tree = ast.parse(content, filename=str(py_file))
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                if alias.name in self.suspicious_patterns['suspicious_imports']:
                                    results['suspicious_imports'].append({
                                        'file': str(py_file),
                                        'line': node.lineno,
                                        'import': alias.name
                                    })
                        
                        elif isinstance(node, ast.Call):
                            if isinstance(node.func, ast.Name):
                                func_name = node.func.id
                                if func_name in self.suspicious_patterns['suspicious_imports']:
                                    results['suspicious_functions'].append({
                                        'file': str(py_file),
                                        'line': node.lineno,
                                        'function': func_name
                                    })
                    
                    # Check for obfuscated code
                    for pattern_type, patterns in self.suspicious_patterns.items():
                        for pattern in patterns:
                            if re.search(pattern, content, re.IGNORECASE):
                                results['obfuscated_code'].append({
                                    'file': str(py_file),
                                    'pattern_type': pattern_type,
                                    'pattern': pattern,
                                    'line': self._find_pattern_line(content, pattern)
                                })
                    
                    # Check for hardcoded secrets
                    secret_patterns = [
                        r'password\s*=\s*[\'"][^\'"]+[\'"]',
                        r'secret\s*=\s*[\'"][^\'"]+[\'"]',
                        r'api_key\s*=\s*[\'"][^\'"]+[\'"]',
                        r'token\s*=\s*[\'"][^\'"]+[\'"]',
                        r'private_key\s*=\s*[\'"][^\'"]+[\'"]'
                    ]
                    
                    for pattern in secret_patterns:
                        matches = re.finditer(pattern, content, re.IGNORECASE)
                        for match in matches:
                            results['hardcoded_secrets'].append({
                                'file': str(py_file),
                                'pattern': pattern,
                                'line': self._find_pattern_line(content, match.group())
                            })
                    
                    # Check for encoded data
                    encoded_patterns = [
                        r'base64\.[a-zA-Z0-9+/=]{20,}',
                        r'hex\.[0-9a-fA-F]{20,}',
                        r'chr\s*\(\s*\d+\s*\)',
                        r'ord\s*\(\s*[\'"][^\'"]+[\'"]\s*\)'
                    ]
                    
                    for pattern in encoded_patterns:
                        matches = re.finditer(pattern, content, re.IGNORECASE)
                        for match in matches:
                            results['encoded_data'].append({
                                'file': str(py_file),
                                'pattern': pattern,
                                'line': self._find_pattern_line(content, match.group())
                            })
                
                except Exception as e:
                    logger.error(f"Error analyzing {py_file}: {e}")
        
        except Exception as e:
            logger.error(f"Source code audit error: {e}")
        
        return results
    
    def audit_network_connections(self) -> Dict[str, Any]:
        """Audit network connections for suspicious activity"""
        results = {
            'unusual_connections': [],
            'listening_ports': [],
            'suspicious_endpoints': []
        }
        
        try:
            # Check for listening ports (Unix/Linux)
            if os.name != 'nt':
                try:
                    output = subprocess.check_output(['netstat', '-tlnp'], stderr=subprocess.DEVNULL)
                    lines = output.decode().split('\n')
                    
                    for line in lines[2:]:  # Skip header lines
                        if line.strip():
                            parts = line.split()
                            if len(parts) >= 4:
                                address = parts[3]
                                port = parts[3].split(':')[-1]
                                
                                # Check for suspicious ports
                                suspicious_ports = ['4444', '5555', '6666', '7777', '8888', '9999', '31337', '12345']
                                if port in suspicious_ports:
                                    results['unusual_connections'].append({
                                        'address': address,
                                        'port': port,
                                        'process': parts[6] if len(parts) > 6 else 'unknown'
                                    })
                                
                                results['listening_ports'].append({
                                    'address': address,
                                    'port': port,
                                    'process': parts[6] if len(parts) > 6 else 'unknown'
                                })
                
                except subprocess.CalledProcessError:
                    pass
        
        except Exception as e:
            logger.error(f"Network connection audit error: {e}")
        
        return results
    
    def audit_running_processes(self) -> Dict[str, Any]:
        """Audit running processes for suspicious activity"""
        results = {
            'suspicious_processes': [],
            'unusual_permissions': []
        }
        
        try:
            # Check current process
            current_pid = os.getpid()
            current_process = subprocess.check_output(['ps', '-p', str(current_pid)], stderr=subprocess.DEVNULL)
            
            # Check for unusual command line arguments
            if len(current_process.decode().split()) > 10:
                results['suspicious_processes'].append({
                    'pid': current_pid,
                    'command': current_process.decode(),
                    'reason': 'Excessive command line arguments'
                })
        
        except Exception as e:
            logger.error(f"Process audit error: {e}")
        
        return results
    
    def audit_configuration(self) -> Dict[str, Any]:
        """Audit configuration for security issues"""
        results = {
            'weak_settings': [],
            'default_credentials': [],
            'insecure_config': []
        }
        
        try:
            # Check for default credentials
            if hasattr(settings, 'secret_key'):
                if settings.secret_key == 'your-secret-key-change-in-production':
                    results['default_credentials'].append('Default secret key in use')
            
            # Check for weak security settings
            if hasattr(settings, 'access_token_expire_minutes'):
                if settings.access_token_expire_minutes > 1440:  # 24 hours
                    results['weak_settings'].append('Token expiration too long')
            
            # Check for insecure configurations
            if hasattr(settings, 'rate_limit_requests'):
                if settings.rate_limit_requests > 1000:
                    results['insecure_config'].append('Rate limit too permissive')
        
        except Exception as e:
            logger.error(f"Configuration audit error: {e}")
        
        return results
    
    def audit_dependencies(self) -> Dict[str, Any]:
        """Audit dependencies for known vulnerabilities"""
        results = {
            'vulnerable_packages': [],
            'outdated_packages': [],
            'suspicious_packages': []
        }
        
        try:
            # Check requirements.txt for suspicious packages
            req_file = Path('requirements.txt')
            if req_file.exists():
                with open(req_file, 'r') as f:
                    requirements = f.read()
                
                # Check for suspicious package names
                suspicious_packages = ['backdoor', 'shell', 'rootkit', 'keylogger', 'spyware']
                
                for line in requirements.split('\n'):
                    if line.strip() and not line.startswith('#'):
                        package_name = line.split('==')[0].split('>=')[0].split('<=')[0].strip()
                        
                        if any(sus_pkg in package_name.lower() for sus_pkg in suspicious_packages):
                            results['suspicious_packages'].append(package_name)
        
        except Exception as e:
            logger.error(f"Dependency audit error: {e}")
        
        return results
    
    def audit_environment(self) -> Dict[str, Any]:
        """Audit environment variables for sensitive data"""
        results = {
            'sensitive_env_vars': [],
            'suspicious_vars': []
        }
        
        try:
            # Check for sensitive environment variables
            sensitive_patterns = [
                r'password', r'secret', r'key', r'token', r'credential',
                r'private', r'auth', r'api_key', r'database_url'
            ]
            
            for env_var, value in os.environ.items():
                # Check for sensitive variables
                for pattern in sensitive_patterns:
                    if re.search(pattern, env_var, re.IGNORECASE):
                        results['sensitive_env_vars'].append(env_var)
                        break
                
                # Check for suspicious values
                if value and len(value) > 1000:  # Very long values
                    results['suspicious_vars'].append({
                        'variable': env_var,
                        'reason': 'Unusually long value'
                    })
        
        except Exception as e:
            logger.error(f"Environment audit error: {e}")
        
        return results
    
    def audit_runtime_behavior(self) -> Dict[str, Any]:
        """Audit runtime behavior for anomalies"""
        results = {
            'unusual_imports': [],
            'dynamic_execution': [],
            'file_operations': []
        }
        
        try:
            # Monitor current process for unusual behavior
            current_pid = os.getpid()
            
            # Check memory usage patterns
            try:
                import psutil
                process = psutil.Process(current_pid)
                memory_info = process.memory_info()
                
                # Check for unusual memory patterns
                if memory_info.rss > 1024 * 1024 * 1024:  # > 1GB
                    results['unusual_imports'].append('High memory usage detected')
            except ImportError:
                pass
        
        except Exception as e:
            logger.error(f"Runtime audit error: {e}")
        
        return results
    
    def _should_skip_file(self, file_path: Path) -> bool:
        """Determine if file should be skipped during audit"""
        skip_patterns = [
            '__pycache__', '.git', 'node_modules', '.venv', 'venv',
            '.pytest_cache', 'build', 'dist', '.tox'
        ]
        
        return any(pattern in str(file_path) for pattern in skip_patterns)
    
    def _find_pattern_line(self, content: str, pattern: str) -> int:
        """Find line number where pattern occurs"""
        lines = content.split('\n')
        for i, line in enumerate(lines, 1):
            if re.search(pattern, line, re.IGNORECASE):
                return i
        return 0
    
    def _calculate_overall_risk(self, audit_results: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate overall risk score from audit results"""
        risk_factors = []
        
        # File integrity risks
        file_results = audit_results.get('file_integrity', {})
        risk_factors.extend([
            len(file_results.get('suspicious_files', [])) * 10,
            len(file_results.get('modified_files', [])) * 5,
            len(file_results.get('unusual_permissions', [])) * 15,
            len(file_results.get('hidden_files', [])) * 5
        ])
        
        # Code analysis risks
        code_results = audit_results.get('code_analysis', {})
        risk_factors.extend([
            len(code_results.get('suspicious_imports', [])) * 20,
            len(code_results.get('obfuscated_code', [])) * 25,
            len(code_results.get('hardcoded_secrets', [])) * 30,
            len(code_results.get('suspicious_functions', [])) * 20,
            len(code_results.get('encoded_data', [])) * 15
        ])
        
        # Network risks
        network_results = audit_results.get('network_connections', {})
        risk_factors.extend([
            len(network_results.get('unusual_connections', [])) * 25,
            len(network_results.get('listening_ports', [])) * 10,
            len(network_results.get('suspicious_endpoints', [])) * 20
        ])
        
        # Configuration risks
        config_results = audit_results.get('configuration_audit', {})
        risk_factors.extend([
            len(config_results.get('weak_settings', [])) * 15,
            len(config_results.get('default_credentials', [])) * 35,
            len(config_results.get('insecure_config', [])) * 20
        ])
        
        # Dependency risks
        dep_results = audit_results.get('dependency_audit', {})
        risk_factors.extend([
            len(dep_results.get('vulnerable_packages', [])) * 30,
            len(dep_results.get('outdated_packages', [])) * 10,
            len(dep_results.get('suspicious_packages', [])) * 40
        ])
        
        # Environment risks
        env_results = audit_results.get('environment_audit', {})
        risk_factors.extend([
            len(env_results.get('sensitive_env_vars', [])) * 20,
            len(env_results.get('suspicious_vars', [])) * 15
        ])
        
        # Runtime risks
        runtime_results = audit_results.get('runtime_audit', {})
        risk_factors.extend([
            len(runtime_results.get('unusual_imports', [])) * 10,
            len(runtime_results.get('dynamic_execution', [])) * 30,
            len(runtime_results.get('file_operations', [])) * 15
        ])
        
        total_risk = sum(risk_factors)
        
        # Determine risk level
        if total_risk >= 500:
            risk_level = "CRITICAL"
            risk_score = min(100, total_risk / 10)
        elif total_risk >= 300:
            risk_level = "HIGH"
            risk_score = min(90, total_risk / 10)
        elif total_risk >= 150:
            risk_level = "MEDIUM"
            risk_score = min(70, total_risk / 10)
        elif total_risk >= 50:
            risk_level = "LOW"
            risk_score = min(40, total_risk / 10)
        else:
            risk_level = "MINIMAL"
            risk_score = min(20, total_risk / 10)
        
        return {
            'total_risk_score': round(risk_score, 2),
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'critical_findings': self._get_critical_findings(audit_results)
        }
    
    def _get_critical_findings(self, audit_results: Dict[str, Any]) -> List[str]:
        """Extract most critical findings that need immediate attention"""
        critical_findings = []
        
        # Check for backdoor indicators
        code_results = audit_results.get('code_analysis', {})
        if code_results.get('suspicious_imports'):
            critical_findings.append("Suspicious imports detected - potential backdoor")
        
        if code_results.get('hardcoded_secrets'):
            critical_findings.append("Hardcoded secrets found - security breach risk")
        
        # Check for default credentials
        config_results = audit_results.get('configuration_audit', {})
        if config_results.get('default_credentials'):
            critical_findings.append("Default credentials in use - immediate security risk")
        
        # Check for suspicious packages
        dep_results = audit_results.get('dependency_audit', {})
        if dep_results.get('suspicious_packages'):
            critical_findings.append("Suspicious packages detected - potential malware")
        
        return critical_findings
    
    def _generate_recommendations(self, audit_results: Dict[str, Any]) -> List[str]:
        """Generate security recommendations based on audit results"""
        recommendations = []
        
        # File integrity recommendations
        file_results = audit_results.get('file_integrity', {})
        if file_results.get('suspicious_files'):
            recommendations.append("Review and remove suspicious files immediately")
        
        if file_results.get('unusual_permissions'):
            recommendations.append("Review file permissions and restrict access")
        
        # Code analysis recommendations
        code_results = audit_results.get('code_analysis', {})
        if code_results.get('suspicious_imports'):
            recommendations.append("Remove suspicious imports and review code for backdoors")
        
        if code_results.get('hardcoded_secrets'):
            recommendations.append("Remove hardcoded secrets and use proper secret management")
        
        if code_results.get('obfuscated_code'):
            recommendations.append("Review obfuscated code for potential backdoors")
        
        # Configuration recommendations
        config_results = audit_results.get('configuration_audit', {})
        if config_results.get('default_credentials'):
            recommendations.append("Change default credentials immediately")
        
        if config_results.get('weak_settings'):
            recommendations.append("Strengthen security configuration settings")
        
        # Network recommendations
        network_results = audit_results.get('network_connections', {})
        if network_results.get('unusual_connections'):
            recommendations.append("Investigate unusual network connections")
        
        # General recommendations
        recommendations.extend([
            "Implement regular security audits",
            "Use secret management for sensitive data",
            "Keep dependencies updated",
            "Monitor system logs for suspicious activity",
            "Implement principle of least privilege"
        ])
        
        return recommendations

# Global security auditor instance
security_auditor = SecurityAuditor()

def conduct_security_audit() -> Dict[str, Any]:
    """Conduct comprehensive security audit"""
    return security_auditor.comprehensive_audit()

def get_audit_results() -> List[Dict[str, Any]]:
    """Get historical audit results"""
    return security_auditor.audit_results
