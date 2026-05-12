from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
import time
import os
from contextlib import asynccontextmanager

from app.api.routes import router
from app.core.config import get_settings
from app.core.logging import get_logger, log_api_request, log_security_event, log_error
from app.core.database import initialize_database, get_database_stats
from app.core.monitoring import (
    get_metrics_collector, get_health_checker, get_alert_manager,
    increment_metric_counter, get_system_health, get_current_metrics
)
from app.core.backup import get_backup_manager
from app.core.auth import init_default_admin
from app.core.rate_limiter import RateLimitMiddleware
from app.core.enterprise_security import assess_request_threat, generate_security_report
from app.core.memory_optimizer import get_memory_optimizer
from app.core.security_audit import conduct_security_audit, get_audit_results

settings = get_settings()
logger = get_logger("main")
security = HTTPBearer()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    logger.info("Starting USIP Security Intelligence Platform")
    
    try:
        # Initialize database
        initialize_database()
        logger.info("Database initialized")
        
        # Initialize default admin user
        init_default_admin()
        logger.info("Default admin user initialized")
        
        # Start metrics collection
        metrics_collector = get_metrics_collector()
        metrics_collector.set_start_time(time.time())
        logger.info("Metrics collection started")
        
        # Start real-time correlation if enabled
        if settings.realtime_enabled:
            from app.services.realtime_correlation import start_realtime_engine
            start_realtime_engine()
            logger.info("Real-time correlation engine started")
        
        # Initialize backup manager
        backup_manager = get_backup_manager()
        logger.info("Backup manager initialized")
        
        logger.info("USIP platform startup completed")
        
    except Exception as e:
        log_error("main", e, {"operation": "startup"})
        raise
    
    yield
    
    # Shutdown
    logger.info("Shutting down USIP Security Intelligence Platform")
    
    try:
        # Stop real-time correlation
        if settings.realtime_enabled:
            from app.services.realtime_correlation import stop_realtime_engine
            stop_realtime_engine()
            logger.info("Real-time correlation engine stopped")
        
        # Stop metrics collection
        metrics_collector = get_metrics_collector()
        metrics_collector.stop_collection()
        logger.info("Metrics collection stopped")
        
        # Close database connections
        from app.core.database import get_connection_pool
        pool = get_connection_pool()
        pool.close_all()
        logger.info("Database connections closed")
        
        logger.info("USIP platform shutdown completed")
        
    except Exception as e:
        log_error("main", e, {"operation": "shutdown"})

app = FastAPI(
    title=settings.api_title,
    version=settings.api_version,
    description=settings.api_description,
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add rate limiting middleware
app.add_middleware(RateLimitMiddleware)

# Request logging middleware with enterprise security
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    
    # Get client info
    client_ip = request.client.host
    user_agent = request.headers.get("user-agent")
    
    # Check for forwarded IP
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()
    
    # Enterprise security assessment
    request_data = {
        'ip': client_ip,
        'user_agent': user_agent,
        'url': str(request.url),
        'method': request.method,
        'headers': dict(request.headers),
        'body': await request.body()
    }
    
    threat_assessment = assess_request_threat(request_data)
    
    # Block high-threat requests
    if threat_assessment['threat_level'] in ['CRITICAL', 'HIGH']:
        log_security_event(
            event_type="threat_blocked",
            details=threat_assessment,
            severity=threat_assessment['threat_level'],
            ip_address=client_ip
        )
        return JSONResponse(
            status_code=403,
            content={"error": "Request blocked due to security policy", "threat_level": threat_assessment['threat_level']}
        )
    
    try:
        response = await call_next(request)
        
        # Log request with threat context
        duration = time.time() - start_time
        log_api_request(
            method=request.method,
            endpoint=str(request.url),
            ip_address=client_ip,
            response_status=response.status_code,
            response_time=duration,
            user_agent=user_agent
        )
        
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        
        # Increment metrics
        increment_metric_counter("request_count")
        if response.status_code >= 400:
            increment_metric_counter("error_count")
        
        return response
        
    except Exception as e:
        # Log error
        log_error("main", e, {
            "method": request.method,
            "endpoint": str(request.url),
            "client_ip": client_ip,
            "threat_assessment": threat_assessment
        })
        
        increment_metric_counter("error_count")
        raise

# Include API routes
app.include_router(router, prefix="/api")

# Health check endpoint
@app.get("/api/health")
async def health_check():
    """Comprehensive health check"""
    try:
        health_status = get_system_health()
        current_metrics = get_current_metrics()
        db_stats = get_database_stats()
        backup_stats = get_backup_manager().get_backup_stats()
        
        return {
            "status": health_status["status"],
            "timestamp": health_status["timestamp"],
            "version": settings.api_version,
            "uptime_seconds": current_metrics["counters"]["request_count"],  # Simplified
            "components": health_status["checks"],
            "metrics": {
                "requests": current_metrics["counters"]["request_count"],
                "errors": current_metrics["counters"]["error_count"],
                "active_connections": current_metrics["counters"]["active_connections"],
                "ml_predictions": current_metrics["counters"]["ml_predictions"]
            },
            "database": {
                "total_records": sum(db_stats.get(f"{table}_count", 0) 
                                  for table in ["logs", "ip_baselines", "users", "api_keys"]),
                "connection_pool": {
                    "total": db_stats.get("total_connections", 0),
                    "active": db_stats.get("active_connections", 0),
                    "available": db_stats.get("available_connections", 0)
                }
            },
            "backup": {
                "total_backups": backup_stats["total_backups"],
                "last_backup": backup_stats["last_backup_time"],
                "backup_in_progress": backup_stats["backup_in_progress"]
            }
        }
        
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/health"})
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "error": str(e),
                "timestamp": time.time()
            }
        )

# Metrics endpoint
@app.get("/api/metrics")
async def get_metrics():
    """Get current system metrics"""
    try:
        return get_current_metrics()
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/metrics"})
        raise HTTPException(status_code=500, detail="Failed to get metrics")

# Security event logging
@app.post("/api/security/event")
async def log_security_event_endpoint(event: dict):
    """Log security events"""
    try:
        log_security_event(
            event_type=event.get("event_type", "unknown"),
            details=event.get("details", {}),
            severity=event.get("severity", "INFO"),
            ip_address=event.get("ip_address"),
            user_id=event.get("user_id")
        )
        
        return {"success": True, "message": "Security event logged"}
        
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/security/event"})
        raise HTTPException(status_code=500, detail="Failed to log security event")

# Security report endpoint
@app.get("/api/security/report")
async def security_report():
    """Generate enterprise security report"""
    try:
        return generate_security_report()
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/security/report"})
        raise HTTPException(status_code=500, detail="Failed to generate security report")

# Security audit endpoint
@app.post("/api/security/audit")
async def security_audit_endpoint():
    """Conduct comprehensive security audit"""
    try:
        audit_results = conduct_security_audit()
        return {
            "success": True,
            "audit_results": audit_results,
            "timestamp": audit_results["timestamp"]
        }
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/security/audit"})
        raise HTTPException(status_code=500, detail="Security audit failed")

# Memory usage endpoint
@app.get("/api/memory")
async def memory_usage():
    """Get memory usage statistics"""
    try:
        memory_optimizer = get_memory_optimizer()
        return memory_optimizer.get_memory_stats()
    except Exception as e:
        log_error("main", e, {"endpoint": "/api/memory"})
        raise HTTPException(status_code=500, detail="Failed to get memory stats")

# Root endpoint
@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "name": settings.api_title,
        "version": settings.api_version,
        "description": settings.api_description,
        "status": "running",
        "endpoints": {
            "health": "/api/health",
            "metrics": "/api/metrics",
            "memory": "/api/memory",
            "security_report": "/api/security/report",
            "security_audit": "/api/security/audit",
            "docs": "/docs",
            "api": "/api"
        }
    }