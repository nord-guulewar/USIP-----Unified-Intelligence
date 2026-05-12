import time
import threading
import psutil
import json
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
from collections import defaultdict, deque
from pathlib import Path

from app.core.config import get_settings
from app.core.logging import get_logger, log_performance, log_error
from app.core.database import get_database_stats

settings = get_settings()
logger = get_logger("monitoring")

class MetricsCollector:
    """Collect and store system and application metrics"""
    
    def __init__(self):
        self.metrics = defaultdict(deque)
        self.max_history = 1000  # Keep last 1000 data points
        self.collection_interval = 30  # seconds
        self.running = False
        self.collection_thread = None
        
        # Performance counters
        self.request_count = 0
        self.error_count = 0
        self.active_connections = 0
        self.ml_predictions = 0
        self.alerts_generated = 0
        
        # Start collection thread
        self.start_collection()
    
    def start_collection(self):
        """Start metrics collection thread"""
        if not self.running:
            self.running = True
            self.collection_thread = threading.Thread(target=self._collection_loop, daemon=True)
            self.collection_thread.start()
            logger.info("Metrics collection started")
    
    def stop_collection(self):
        """Stop metrics collection"""
        self.running = False
        if self.collection_thread:
            self.collection_thread.join(timeout=10)
        logger.info("Metrics collection stopped")
    
    def _collection_loop(self):
        """Main collection loop"""
        while self.running:
            try:
                self._collect_system_metrics()
                self._collect_application_metrics()
                time.sleep(self.collection_interval)
            except Exception as e:
                log_error("monitoring", e, {"operation": "collection_loop"})
                time.sleep(self.collection_interval)
    
    def _collect_system_metrics(self):
        """Collect system-level metrics"""
        timestamp = time.time()
        
        try:
            # CPU metrics
            cpu_percent = psutil.cpu_percent(interval=1)
            cpu_count = psutil.cpu_count()
            
            # Memory metrics
            memory = psutil.virtual_memory()
            
            # Disk metrics
            disk = psutil.disk_usage('/')
            
            # Network metrics
            network = psutil.net_io_counters()
            
            system_metrics = {
                "timestamp": timestamp,
                "cpu_percent": cpu_percent,
                "cpu_count": cpu_count,
                "memory_percent": memory.percent,
                "memory_available_gb": memory.available / (1024**3),
                "memory_used_gb": memory.used / (1024**3),
                "disk_percent": (disk.used / disk.total) * 100,
                "disk_free_gb": disk.free / (1024**3),
                "network_bytes_sent": network.bytes_sent,
                "network_bytes_recv": network.bytes_recv,
                "network_packets_sent": network.packets_sent,
                "network_packets_recv": network.packets_recv
            }
            
            self._add_metric("system", system_metrics)
            
        except Exception as e:
            log_error("monitoring", e, {"operation": "collect_system_metrics"})
    
    def _collect_application_metrics(self):
        """Collect application-level metrics"""
        timestamp = time.time()
        
        try:
            # Database metrics
            db_stats = get_database_stats()
            
            # Process metrics
            process = psutil.Process()
            process_memory = process.memory_info()
            
            app_metrics = {
                "timestamp": timestamp,
                "request_count": self.request_count,
                "error_count": self.error_count,
                "active_connections": self.active_connections,
                "ml_predictions": self.ml_predictions,
                "alerts_generated": self.alerts_generated,
                "process_memory_mb": process_memory.rss / (1024**2),
                "process_memory_vms_mb": process_memory.vms / (1024**2),
                "process_cpu_percent": process.cpu_percent(),
                "process_threads": process.num_threads(),
                "uptime_seconds": time.time() - self._get_start_time(),
                **db_stats
            }
            
            self._add_metric("application", app_metrics)
            
        except Exception as e:
            log_error("monitoring", e, {"operation": "collect_application_metrics"})
    
    def _add_metric(self, category: str, metric_data: Dict[str, Any]):
        """Add metric data to history"""
        self.metrics[category].append(metric_data)
        
        # Keep only recent data
        while len(self.metrics[category]) > self.max_history:
            self.metrics[category].popleft()
    
    def _get_start_time(self) -> float:
        """Get application start time"""
        # This should be set when the application starts
        return getattr(self, '_start_time', time.time())
    
    def set_start_time(self, start_time: float):
        """Set application start time"""
        self._start_time = start_time
    
    def increment_counter(self, counter_name: str, value: int = 1):
        """Increment a performance counter"""
        if hasattr(self, counter_name):
            setattr(self, counter_name, getattr(self, counter_name) + value)
    
    def get_metrics(self, category: str = None, since: Optional[float] = None) -> Dict[str, Any]:
        """Get collected metrics"""
        if category:
            metrics_data = list(self.metrics[category])
        else:
            metrics_data = {cat: list(data) for cat, data in self.metrics.items()}
        
        if since:
            # Filter by timestamp
            if isinstance(metrics_data, dict):
                for cat, data in metrics_data.items():
                    metrics_data[cat] = [m for m in data if m.get("timestamp", 0) >= since]
            else:
                metrics_data = [m for m in metrics_data if m.get("timestamp", 0) >= since]
        
        return metrics_data
    
    def get_current_metrics(self) -> Dict[str, Any]:
        """Get current system and application metrics"""
        current_time = time.time()
        
        # Get latest metrics
        latest_system = self.metrics["system"][-1] if self.metrics["system"] else {}
        latest_app = self.metrics["application"][-1] if self.metrics["application"] else {}
        
        return {
            "timestamp": current_time,
            "system": latest_system,
            "application": latest_app,
            "counters": {
                "request_count": self.request_count,
                "error_count": self.error_count,
                "active_connections": self.active_connections,
                "ml_predictions": self.ml_predictions,
                "alerts_generated": self.alerts_generated
            }
        }

class HealthChecker:
    """Health check system for application components"""
    
    def __init__(self):
        self.health_checks = {}
        self.last_check_time = 0
        self.check_interval = 60  # seconds
        self.health_status = "unknown"
        self.check_results = {}
        
        # Register default health checks
        self.register_health_check("database", self._check_database)
        self.register_health_check("disk_space", self._check_disk_space)
        self.register_health_check("memory", self._check_memory)
        self.register_health_check("ml_models", self._check_ml_models)
    
    def register_health_check(self, name: str, check_func):
        """Register a health check function"""
        self.health_checks[name] = check_func
    
    def check_health(self, force: bool = False) -> Dict[str, Any]:
        """Perform all health checks"""
        current_time = time.time()
        
        # Don't check too frequently unless forced
        if not force and (current_time - self.last_check_time) < self.check_interval:
            return self.check_results
        
        results = {}
        overall_healthy = True
        
        for name, check_func in self.health_checks.items():
            try:
                start_time = time.time()
                result = check_func()
                duration = time.time() - start_time
                
                # Normalize result format
                if isinstance(result, bool):
                    result = {"healthy": result, "duration": duration}
                elif isinstance(result, dict) and "healthy" not in result:
                    result["healthy"] = True
                    result["duration"] = duration
                
                results[name] = result
                
                if not result.get("healthy", False):
                    overall_healthy = False
                    
            except Exception as e:
                log_error("monitoring", e, {"health_check": name})
                results[name] = {
                    "healthy": False,
                    "error": str(e),
                    "duration": time.time() - start_time
                }
                overall_healthy = False
        
        self.check_results = {
            "overall_healthy": overall_healthy,
            "status": "healthy" if overall_healthy else "unhealthy",
            "timestamp": current_time,
            "checks": results,
            "check_interval": self.check_interval
        }
        
        self.last_check_time = current_time
        self.health_status = "healthy" if overall_healthy else "unhealthy"
        
        return self.check_results
    
    def _check_database(self) -> Dict[str, Any]:
        """Check database connectivity"""
        try:
            from app.core.database import execute_query
            
            # Simple connectivity test
            result = execute_query("SELECT 1", fetch_one=True)
            
            if result and result[0] == 1:
                return {"healthy": True, "message": "Database connection successful"}
            else:
                return {"healthy": False, "message": "Database query failed"}
                
        except Exception as e:
            return {"healthy": False, "message": f"Database error: {str(e)}"}
    
    def _check_disk_space(self) -> Dict[str, Any]:
        """Check available disk space"""
        try:
            disk = psutil.disk_usage('/')
            free_percent = (disk.free / disk.total) * 100
            
            if free_percent < 5:
                return {"healthy": False, "message": f"Low disk space: {free_percent:.1f}% free"}
            elif free_percent < 10:
                return {"healthy": True, "warning": f"Low disk space: {free_percent:.1f}% free"}
            else:
                return {"healthy": True, "free_percent": free_percent}
                
        except Exception as e:
            return {"healthy": False, "message": f"Disk check error: {str(e)}"}
    
    def _check_memory(self) -> Dict[str, Any]:
        """Check memory usage"""
        try:
            memory = psutil.virtual_memory()
            
            if memory.percent > 90:
                return {"healthy": False, "message": f"High memory usage: {memory.percent:.1f}%"}
            elif memory.percent > 80:
                return {"healthy": True, "warning": f"High memory usage: {memory.percent:.1f}%"}
            else:
                return {"healthy": True, "memory_percent": memory.percent}
                
        except Exception as e:
            return {"healthy": False, "message": f"Memory check error: {str(e)}"}
    
    def _check_ml_models(self) -> Dict[str, Any]:
        """Check ML model availability"""
        try:
            from app.services.ml_anomaly_detector import get_detector_stats
            
            stats = get_detector_stats()
            
            if not stats.get("model_trained", False):
                return {"healthy": False, "message": "ML models not trained"}
            else:
                return {"healthy": True, "stats": stats}
                
        except Exception as e:
            return {"healthy": False, "message": f"ML model check error: {str(e)}"}

class AlertManager:
    """Manage system alerts and notifications"""
    
    def __init__(self):
        self.alerts = deque(maxlen=1000)
        self.alert_rules = {}
        self.last_notifications = {}
        
        # Register default alert rules
        self.register_alert_rule("high_cpu", self._check_high_cpu, threshold=80)
        self.register_alert_rule("high_memory", self._check_high_memory, threshold=85)
        self.register_alert_rule("disk_space", self._check_disk_space_alert, threshold=90)
        self.register_alert_rule("error_rate", self._check_error_rate, threshold=10)
    
    def register_alert_rule(self, name: str, check_func, **kwargs):
        """Register an alert rule"""
        self.alert_rules[name] = {"func": check_func, "kwargs": kwargs}
    
    def check_alerts(self, metrics: Dict[str, Any]):
        """Check all alert rules against current metrics"""
        current_time = time.time()
        
        for name, rule in self.alert_rules.items():
            try:
                should_alert, message, severity = rule["func"](metrics, **rule["kwargs"])
                
                if should_alert:
                    # Check if we should suppress this alert (rate limiting)
                    if self._should_suppress_alert(name, current_time):
                        continue
                    
                    alert = {
                        "id": len(self.alerts) + 1,
                        "name": name,
                        "message": message,
                        "severity": severity,
                        "timestamp": current_time,
                        "metrics": metrics
                    }
                    
                    self.alerts.append(alert)
                    self.last_notifications[name] = current_time
                    
                    # Log the alert
                    logger.warning(f"ALERT: {name} - {message}")
                    
            except Exception as e:
                log_error("monitoring", e, {"alert_rule": name})
    
    def _should_suppress_alert(self, alert_name: str, current_time: float) -> bool:
        """Check if alert should be suppressed (rate limiting)"""
        last_notification = self.last_notifications.get(alert_name, 0)
        return (current_time - last_notification) < 300  # 5 minutes
    
    def _check_high_cpu(self, metrics: Dict[str, Any], threshold: float) -> tuple:
        """Check for high CPU usage"""
        system_metrics = metrics.get("system", {})
        cpu_percent = system_metrics.get("cpu_percent", 0)
        
        if cpu_percent > threshold:
            return True, f"High CPU usage: {cpu_percent:.1f}%", "warning"
        return False, "", "info"
    
    def _check_high_memory(self, metrics: Dict[str, Any], threshold: float) -> tuple:
        """Check for high memory usage"""
        system_metrics = metrics.get("system", {})
        memory_percent = system_metrics.get("memory_percent", 0)
        
        if memory_percent > threshold:
            return True, f"High memory usage: {memory_percent:.1f}%", "warning"
        return False, "", "info"
    
    def _check_disk_space_alert(self, metrics: Dict[str, Any], threshold: float) -> tuple:
        """Check for low disk space"""
        system_metrics = metrics.get("system", {})
        disk_percent = system_metrics.get("disk_percent", 0)
        
        if disk_percent > threshold:
            return True, f"Low disk space: {disk_percent:.1f}% used", "critical"
        return False, "", "info"
    
    def _check_error_rate(self, metrics: Dict[str, Any], threshold: float) -> tuple:
        """Check for high error rate"""
        app_metrics = metrics.get("application", {})
        request_count = app_metrics.get("request_count", 0)
        error_count = app_metrics.get("error_count", 0)
        
        if request_count > 0:
            error_rate = (error_count / request_count) * 100
            if error_rate > threshold:
                return True, f"High error rate: {error_rate:.1f}%", "warning"
        
        return False, "", "info"
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts"""
        return list(self.alerts)[-limit:]

# Global instances
metrics_collector = MetricsCollector()
health_checker = HealthChecker()
alert_manager = AlertManager()

def get_metrics_collector() -> MetricsCollector:
    """Get global metrics collector"""
    return metrics_collector

def get_health_checker() -> HealthChecker:
    """Get global health checker"""
    return health_checker

def get_alert_manager() -> AlertManager:
    """Get global alert manager"""
    return alert_manager

def increment_metric_counter(counter_name: str, value: int = 1):
    """Increment a metric counter"""
    metrics_collector.increment_counter(counter_name, value)

def get_system_health(force: bool = False) -> Dict[str, Any]:
    """Get system health status"""
    return health_checker.check_health(force)

def get_current_metrics() -> Dict[str, Any]:
    """Get current system metrics"""
    return metrics_collector.get_current_metrics()

def get_recent_alerts(limit: int = 50) -> List[Dict[str, Any]]:
    """Get recent alerts"""
    return alert_manager.get_recent_alerts(limit)
