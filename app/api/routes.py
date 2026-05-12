from fastapi import APIRouter, Request, HTTPException
from fastapi.templating import Jinja2Templates
from typing import Optional, List, Dict, Any
from pydantic import BaseModel

from app.services.correlation import correlate_and_score, get_correlation_summary, train_correlation_models
from app.services.baseline import BLOCKED_IPS, get_baseline_statistics
from app.services.ml_anomaly_detector import get_detector_stats, train_anomaly_detector
from app.services.realtime_correlation import (
    start_realtime_engine, stop_realtime_engine, get_realtime_stats, 
    get_realtime_alerts, get_active_sessions, add_realtime_log
)
from app.services.multidimensional_correlation import correlate_multidimensional

router = APIRouter()

templates = Jinja2Templates(directory="app/web/templates")

# Pydantic models for request/response
class LogEntry(BaseModel):
    ip: str
    endpoint: str
    user_agent: Optional[str] = None
    geo_data: Optional[Dict[str, Any]] = None

class CorrelationRequest(BaseModel):
    time_window_seconds: Optional[int] = 60
    include_ml: Optional[bool] = True
    include_multidimensional: Optional[bool] = False


@router.get("/dashboard")
def dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {
        "request": request
    })


@router.get("/api/risk")
def risk_api(time_window_seconds: int = 60, include_ml: bool = True):
    """Get risk analysis with optional ML anomaly detection"""
    try:
        risks = correlate_and_score(time_window_seconds)
        summary = get_correlation_summary(time_window_seconds)
        
        response = {
            "risks": risks,
            "summary": summary,
            "time_window": time_window_seconds,
            "ml_enabled": include_ml
        }
        
        return response
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Risk analysis failed: {str(e)}")

@router.post("/api/risk/analyze")
def analyze_correlation(request: CorrelationRequest):
    """Advanced correlation analysis with multiple dimensions"""
    try:
        results = {
            "traditional": correlate_and_score(request.time_window_seconds),
            "summary": get_correlation_summary(request.time_window_seconds)
        }
        
        if request.include_ml:
            results["ml_stats"] = get_detector_stats()
        
        if request.include_multidimensional:
            results["multidimensional"] = correlate_multidimensional(request.time_window_seconds)
        
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Correlation analysis failed: {str(e)}")

@router.get("/api/risk/multidimensional")
def multidimensional_risk_api(time_window_seconds: int = 60):
    """Get multi-dimensional risk analysis"""
    try:
        risks = correlate_multidimensional(time_window_seconds)
        return {
            "multidimensional_risks": risks,
            "time_window": time_window_seconds,
            "analysis_type": "multidimensional"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Multi-dimensional analysis failed: {str(e)}")

@router.post("/api/risk/train")
def train_models(force_retrain: bool = False):
    """Train ML models for anomaly detection"""
    try:
        success = train_correlation_models() if force_retrain else train_anomaly_detector()
        
        return {
            "success": success,
            "message": "Models trained successfully" if success else "Insufficient training data",
            "stats": get_detector_stats()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Model training failed: {str(e)}")

@router.get("/api/stats/baseline")
def baseline_stats_api():
    """Get baseline statistics"""
    try:
        stats = get_baseline_statistics()
        return stats
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Baseline stats failed: {str(e)}")

@router.get("/api/stats/ml")
def ml_stats_api():
    """Get ML detector statistics"""
    try:
        stats = get_detector_stats()
        return stats
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"ML stats failed: {str(e)}")


@router.post("/api/realtime/start")
def start_realtime_api():
    """Start real-time correlation engine"""
    try:
        success = start_realtime_engine()
        return {
            "success": success,
            "message": "Real-time engine started" if success else "Engine already running"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start real-time engine: {str(e)}")

@router.post("/api/realtime/stop")
def stop_realtime_api():
    """Stop real-time correlation engine"""
    try:
        success = stop_realtime_engine()
        return {
            "success": success,
            "message": "Real-time engine stopped" if success else "Engine not running"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to stop real-time engine: {str(e)}")

@router.get("/api/realtime/stats")
def realtime_stats_api():
    """Get real-time engine statistics"""
    try:
        stats = get_realtime_stats()
        return stats
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Real-time stats failed: {str(e)}")

@router.get("/api/realtime/alerts")
def realtime_alerts_api(limit: int = 50):
    """Get recent real-time alerts"""
    try:
        alerts = get_realtime_alerts(limit)
        return {
            "alerts": alerts,
            "count": len(alerts)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get alerts: {str(e)}")

@router.get("/api/realtime/sessions")
def realtime_sessions_api():
    """Get active real-time sessions"""
    try:
        sessions = get_active_sessions()
        return {
            "sessions": sessions,
            "active_ips": len(sessions)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get sessions: {str(e)}")

@router.post("/api/realtime/log")
def add_realtime_log_api(log_entry: LogEntry):
    """Add a log entry for real-time analysis"""
    try:
        from datetime import datetime
        add_realtime_log(
            ip=log_entry.ip,
            endpoint=log_entry.endpoint,
            timestamp=datetime.now(),
            user_agent=log_entry.user_agent,
            geo_data=log_entry.geo_data
        )
        return {
            "success": True,
            "message": "Log entry added for real-time analysis"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to add log entry: {str(e)}")

@router.get("/api/blocked")
def blocked_api():
    """Get list of blocked IPs"""
    return {"blocked": list(BLOCKED_IPS)}

@router.get("/api/health")
def health_check():
    """Health check endpoint"""
    try:
        # Check all components
        baseline_stats = get_baseline_statistics()
        ml_stats = get_detector_stats()
        realtime_stats = get_realtime_stats()
        
        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "components": {
                "baseline": "ok",
                "ml_detector": "ok" if ml_stats.get("model_trained") else "warning",
                "realtime": "ok" if realtime_stats.get("is_running") else "stopped"
            },
            "stats": {
                "tracked_ips": baseline_stats.get("total_tracked_ips", 0),
                "ml_model_trained": ml_stats.get("model_trained", False),
                "realtime_active": realtime_stats.get("is_running", False)
            }
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }