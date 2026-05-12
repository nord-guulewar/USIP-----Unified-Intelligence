import logging
import logging.handlers
import json
import sys
import traceback
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path

from app.core.config import get_settings

settings = get_settings()

class USIPLogger:
    """Enhanced logging system for USIP platform"""
    
    def __init__(self):
        self.loggers = {}
        self.setup_logging()
    
    def setup_logging(self):
        """Setup logging configuration"""
        # Create logs directory if it doesn't exist
        log_file = Path(settings.log_file) if settings.log_file else None
        if log_file:
            log_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Configure root logger
        root_logger = logging.getLogger()
        root_logger.setLevel(getattr(logging, settings.log_level.upper()))
        
        # Clear existing handlers
        root_logger.handlers.clear()
        
        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(getattr(logging, settings.log_level.upper()))
        
        # File handler with rotation
        if log_file:
            file_handler = logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=10*1024*1024,  # 10MB
                backupCount=5
            )
            file_handler.setLevel(logging.DEBUG)
        
        # Create formatters
        console_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        
        file_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(filename)s:%(lineno)d - %(message)s'
        )
        
        # Apply formatters
        console_handler.setFormatter(console_formatter)
        if log_file:
            file_handler.setFormatter(file_formatter)
        
        # Add handlers
        root_logger.addHandler(console_handler)
        if log_file:
            root_logger.addHandler(file_handler)
    
    def get_logger(self, name: str) -> logging.Logger:
        """Get or create logger for specific component"""
        if name not in self.loggers:
            self.loggers[name] = logging.getLogger(name)
        return self.loggers[name]
    
    def log_security_event(self, event_type: str, details: Dict[str, Any], 
                        severity: str = "INFO", user_id: Optional[int] = None,
                        ip_address: Optional[str] = None):
        """Log security events with structured data"""
        logger = self.get_logger("security")
        
        security_log = {
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            "severity": severity,
            "user_id": user_id,
            "ip_address": ip_address,
            "details": details
        }
        
        log_message = f"SECURITY_EVENT: {json.dumps(security_log)}"
        
        if severity.upper() == "CRITICAL":
            logger.critical(log_message)
        elif severity.upper() == "ERROR":
            logger.error(log_message)
        elif severity.upper() == "WARNING":
            logger.warning(log_message)
        else:
            logger.info(log_message)
    
    def log_api_request(self, method: str, endpoint: str, user_id: Optional[int] = None,
                       ip_address: Optional[str] = None, response_status: int = 200,
                       response_time: float = 0, user_agent: Optional[str] = None):
        """Log API requests for monitoring and auditing"""
        logger = self.get_logger("api")
        
        api_log = {
            "timestamp": datetime.utcnow().isoformat(),
            "method": method,
            "endpoint": endpoint,
            "user_id": user_id,
            "ip_address": ip_address,
            "response_status": response_status,
            "response_time_ms": round(response_time * 1000, 2),
            "user_agent": user_agent
        }
        
        log_message = f"API_REQUEST: {json.dumps(api_log)}"
        
        if response_status >= 500:
            logger.error(log_message)
        elif response_status >= 400:
            logger.warning(log_message)
        else:
            logger.info(log_message)
    
    def log_ml_event(self, event_type: str, model_name: str, details: Dict[str, Any]):
        """Log ML model events"""
        logger = self.get_logger("ml")
        
        ml_log = {
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            "model_name": model_name,
            "details": details
        }
        
        log_message = f"ML_EVENT: {json.dumps(ml_log)}"
        
        if event_type in ["error", "failure"]:
            logger.error(log_message)
        elif event_type in ["warning", "retrain"]:
            logger.warning(log_message)
        else:
            logger.info(log_message)
    
    def log_performance(self, component: str, operation: str, duration: float,
                      details: Optional[Dict[str, Any]] = None):
        """Log performance metrics"""
        logger = self.get_logger("performance")
        
        perf_log = {
            "timestamp": datetime.utcnow().isoformat(),
            "component": component,
            "operation": operation,
            "duration_ms": round(duration * 1000, 2),
            "details": details or {}
        }
        
        log_message = f"PERFORMANCE: {json.dumps(perf_log)}"
        
        if duration > 5.0:  # Slow operation
            logger.warning(log_message)
        elif duration > 1.0:  # Moderate operation
            logger.info(log_message)
        else:
            logger.debug(log_message)
    
    def log_error(self, component: str, error: Exception, context: Optional[Dict[str, Any]] = None):
        """Log errors with full context"""
        logger = self.get_logger("errors")
        
        error_log = {
            "timestamp": datetime.utcnow().isoformat(),
            "component": component,
            "error_type": type(error).__name__,
            "error_message": str(error),
            "traceback": traceback.format_exc(),
            "context": context or {}
        }
        
        log_message = f"ERROR: {json.dumps(error_log)}"
        logger.error(log_message)

# Global logger instance
usip_logger = USIPLogger()

def get_logger(name: str) -> logging.Logger:
    """Get logger for specific component"""
    return usip_logger.get_logger(name)

def log_security_event(event_type: str, details: Dict[str, Any], 
                    severity: str = "INFO", user_id: Optional[int] = None,
                    ip_address: Optional[str] = None):
    """Log security events"""
    usip_logger.log_security_event(event_type, details, severity, user_id, ip_address)

def log_api_request(method: str, endpoint: str, user_id: Optional[int] = None,
                  ip_address: Optional[str] = None, response_status: int = 200,
                  response_time: float = 0, user_agent: Optional[str] = None):
    """Log API requests"""
    usip_logger.log_api_request(method, endpoint, user_id, ip_address, 
                             response_status, response_time, user_agent)

def log_ml_event(event_type: str, model_name: str, details: Dict[str, Any]):
    """Log ML events"""
    usip_logger.log_ml_event(event_type, model_name, details)

def log_performance(component: str, operation: str, duration: float,
                 details: Optional[Dict[str, Any]] = None):
    """Log performance metrics"""
    usip_logger.log_performance(component, operation, duration, details)

def log_error(component: str, error: Exception, context: Optional[Dict[str, Any]] = None):
    """Log errors with context"""
    usip_logger.log_error(component, error, context)
