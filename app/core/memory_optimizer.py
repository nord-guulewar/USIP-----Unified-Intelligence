import gc
import sys
import psutil
import time
from typing import Dict, Any, Optional
from collections import deque
import threading
from pathlib import Path

from app.core.logging import get_logger, log_performance
from app.core.config import get_settings

settings = get_settings()
logger = get_logger("memory_optimizer")

class MemoryOptimizer:
    """Memory optimization and monitoring for USIP platform"""
    
    def __init__(self):
        self.process = psutil.Process()
        self.memory_threshold_mb = 512  # Alert if > 512MB
        self.cleanup_interval = 300  # 5 minutes
        self.last_cleanup = time.time()
        self.memory_stats = deque(maxlen=100)  # Keep last 100 measurements
        
        # Start memory monitoring thread
        self.monitoring_thread = threading.Thread(target=self._memory_monitoring_loop, daemon=True)
        self.monitoring_thread.start()
    
    def _memory_monitoring_loop(self):
        """Monitor memory usage and trigger cleanup when needed"""
        while True:
            try:
                memory_info = self.get_memory_info()
                self.memory_stats.append(memory_info)
                
                # Check if cleanup is needed
                if self._should_cleanup(memory_info):
                    self.perform_memory_cleanup()
                
                time.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                logger.error(f"Memory monitoring error: {e}")
                time.sleep(30)
    
    def get_memory_info(self) -> Dict[str, Any]:
        """Get current memory usage information"""
        try:
            memory_info = self.process.memory_info()
            memory_percent = self.process.memory_percent()
            
            return {
                "timestamp": time.time(),
                "rss_mb": memory_info.rss / (1024 * 1024),  # Resident Set Size
                "vms_mb": memory_info.vms / (1024 * 1024),  # Virtual Memory Size
                "percent": memory_percent,
                "available_mb": psutil.virtual_memory().available / (1024 * 1024)
            }
        except Exception as e:
            logger.error(f"Error getting memory info: {e}")
            return {}
    
    def _should_cleanup(self, memory_info: Dict[str, Any]) -> bool:
        """Determine if memory cleanup should be triggered"""
        if not memory_info:
            return False
        
        # Check absolute threshold
        if memory_info.get("rss_mb", 0) > self.memory_threshold_mb:
            return True
        
        # Check if memory usage is trending up
        if len(self.memory_stats) >= 5:
            recent_measurements = list(self.memory_stats)[-5:]
            avg_memory = sum(m.get("rss_mb", 0) for m in recent_measurements) / 5
            if avg_memory > self.memory_threshold_mb * 0.8:  # 80% of threshold
                return True
        
        return False
    
    def perform_memory_cleanup(self):
        """Perform memory cleanup operations"""
        start_time = time.time()
        
        try:
            logger.info("Starting memory cleanup")
            
            # Force garbage collection
            collected = gc.collect()
            logger.info(f"Garbage collected {collected} objects")
            
            # Clear caches
            self._clear_caches()
            
            # Optimize data structures
            self._optimize_data_structures()
            
            # Force another garbage collection
            gc.collect()
            
            duration = time.time() - start_time
            memory_after = self.get_memory_info()
            
            log_performance("memory_optimizer", "cleanup", duration, {
                "objects_collected": collected,
                "memory_before_mb": self.memory_stats[-1].get("rss_mb", 0) if self.memory_stats else 0,
                "memory_after_mb": memory_after.get("rss_mb", 0),
                "memory_saved_mb": self.memory_stats[-1].get("rss_mb", 0) - memory_after.get("rss_mb", 0) if self.memory_stats else 0
            })
            
            logger.info(f"Memory cleanup completed in {duration:.2f}s")
            
        except Exception as e:
            logger.error(f"Memory cleanup failed: {e}")
    
    def _clear_caches(self):
        """Clear various caches to free memory"""
        try:
            # Clear baseline cache
            from app.services.baseline import BASELINE_CACHE
            if hasattr(BASELINE_CACHE, 'clear'):
                BASELINE_CACHE.clear()
                logger.info("Cleared baseline cache")
            
            # Clear ML model cache if exists
            try:
                from app.services.ml_anomaly_detector import detector
                if hasattr(detector, '_clear_cache'):
                    detector._clear_cache()
                    logger.info("Cleared ML detector cache")
            except ImportError:
                pass
            
            # Clear metrics history if too large
            from app.core.monitoring import get_metrics_collector
            metrics_collector = get_metrics_collector()
            if hasattr(metrics_collector, 'metrics'):
                for category, data in metrics_collector.metrics.items():
                    if len(data) > 100:  # Keep only last 100 items
                        # Remove oldest items
                        while len(data) > 100:
                            data.popleft()
                logger.info("Trimmed metrics history")
            
        except Exception as e:
            logger.warning(f"Cache clearing error: {e}")
    
    def _optimize_data_structures(self):
        """Optimize data structures for memory efficiency"""
        try:
            # Optimize rate limiter data structures
            from app.core.rate_limiter import rate_limiter
            if hasattr(rate_limiter, '_cleanup_old_entries'):
                rate_limiter._cleanup_old_entries(time.time())
                logger.info("Optimized rate limiter data structures")
            
            # Optimize real-time correlation data
            try:
                from app.services.realtime_correlation import realtime_engine
                if hasattr(realtime_engine, '_cleanup_old_data'):
                    realtime_engine._cleanup_old_data()
                    logger.info("Optimized real-time correlation data")
            except ImportError:
                pass
            
        except Exception as e:
            logger.warning(f"Data structure optimization error: {e}")
    
    def get_memory_stats(self) -> Dict[str, Any]:
        """Get comprehensive memory statistics"""
        current_memory = self.get_memory_info()
        system_memory = psutil.virtual_memory()
        
        stats = {
            "current": current_memory,
            "system": {
                "total_mb": system_memory.total / (1024 * 1024),
                "available_mb": system_memory.available / (1024 * 1024),
                "percent_used": system_memory.percent,
                "used_mb": system_memory.used / (1024 * 1024)
            },
            "threshold_mb": self.memory_threshold_mb,
            "history_count": len(self.memory_stats),
            "last_cleanup": self.last_cleanup
        }
        
        # Add trend analysis if we have history
        if len(self.memory_stats) >= 10:
            recent_measurements = list(self.memory_stats)[-10:]
            memory_values = [m.get("rss_mb", 0) for m in recent_measurements]
            
            stats["trend"] = {
                "avg_mb": sum(memory_values) / len(memory_values),
                "min_mb": min(memory_values),
                "max_mb": max(memory_values),
                "trend_direction": "increasing" if memory_values[-1] > memory_values[0] else "decreasing"
            }
        
        return stats
    
    def set_memory_threshold(self, threshold_mb: int):
        """Update memory threshold for cleanup"""
        self.memory_threshold_mb = threshold_mb
        logger.info(f"Memory threshold set to {threshold_mb}MB")
    
    def force_cleanup(self):
        """Force immediate memory cleanup"""
        logger.info("Forcing immediate memory cleanup")
        self.perform_memory_cleanup()

# Global memory optimizer instance
memory_optimizer = MemoryOptimizer()

def get_memory_optimizer() -> MemoryOptimizer:
    """Get global memory optimizer"""
    return memory_optimizer

def get_memory_usage() -> Dict[str, Any]:
    """Get current memory usage"""
    return memory_optimizer.get_memory_stats()

def force_memory_cleanup():
    """Force memory cleanup"""
    memory_optimizer.force_cleanup()

# Memory-efficient data structures
class MemoryEfficientDeque:
    """Memory-efficient deque with size limits"""
    
    def __init__(self, maxlen: int = 1000):
        self.maxlen = maxlen
        self.data = []
        self.index = 0
    
    def append(self, item):
        """Append item, removing oldest if at capacity"""
        if len(self.data) < self.maxlen:
            self.data.append(item)
        else:
            self.data[self.index] = item
            self.index = (self.index + 1) % self.maxlen
    
    def __len__(self):
        return len(self.data)
    
    def __getitem__(self, index):
        return self.data[index]
    
    def clear(self):
        """Clear all data"""
        self.data.clear()
        self.index = 0

class MemoryEfficientCache:
    """Memory-efficient cache with LRU eviction"""
    
    def __init__(self, max_size: int = 1000, ttl_seconds: int = 300):
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self.cache = {}
        self.access_times = {}
        self.last_cleanup = time.time()
    
    def get(self, key):
        """Get item from cache"""
        current_time = time.time()
        
        # Check if item exists and is not expired
        if key in self.cache:
            item_time = self.access_times.get(key, 0)
            if current_time - item_time < self.ttl_seconds:
                self.access_times[key] = current_time
                return self.cache[key]
            else:
                # Remove expired item
                del self.cache[key]
                del self.access_times[key]
        
        return None
    
    def put(self, key, value):
        """Put item in cache"""
        current_time = time.time()
        
        # Remove oldest item if at capacity
        if len(self.cache) >= self.max_size:
            oldest_key = min(self.access_times.keys(), key=lambda k: self.access_times[k])
            del self.cache[oldest_key]
            del self.access_times[oldest_key]
        
        self.cache[key] = value
        self.access_times[key] = current_time
        
        # Periodic cleanup
        if current_time - self.last_cleanup > 60:  # Every minute
            self._cleanup_expired()
            self.last_cleanup = current_time
    
    def _cleanup_expired(self):
        """Remove expired items"""
        current_time = time.time()
        expired_keys = [
            key for key, access_time in self.access_times.items()
            if current_time - access_time > self.ttl_seconds
        ]
        
        for key in expired_keys:
            if key in self.cache:
                del self.cache[key]
            del self.access_times[key]
    
    def clear(self):
        """Clear all items"""
        self.cache.clear()
        self.access_times.clear()
    
    def size(self) -> int:
        """Get current cache size"""
        return len(self.cache)
