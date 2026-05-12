import os
from pydantic import BaseSettings
from typing import Optional

class Settings(BaseSettings):
    # Database
    database_url: str = "sqlite:///./usip.db"
    
    # Security
    secret_key: str = "your-secret-key-change-in-production"  # Use environment variable in production
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    
    # Rate Limiting
    rate_limit_requests: int = 100
    rate_limit_window: int = 60  # seconds
    
    # Logging
    log_level: str = "INFO"
    log_file: Optional[str] = "usip.log"
    
    # API Settings
    api_title: str = "USIP Security Intelligence Platform"
    api_version: str = "1.0.0"
    api_description: str = "Unified Security Intelligence Platform API"
    
    # ML Settings
    model_retrain_interval: int = 24  # hours
    ml_model_path: str = "app/models"
    
    # Real-time Processing
    realtime_enabled: bool = True
    realtime_interval: int = 5  # seconds
    realtime_window_size: int = 60  # seconds
    
    # Monitoring
    metrics_enabled: bool = True
    health_check_interval: int = 30  # seconds
    
    # GeoIP
    geoip_database_path: Optional[str] = None
    
    # Performance
    max_concurrent_requests: int = 100
    request_timeout: int = 30  # seconds
    
    class Config:
        env_file = ".env"
        case_sensitive = False

# Legacy compatibility
RISK_THRESHOLD = int(os.getenv("RISK_THRESHOLD", 50))
DB_NAME = os.getenv("DB_NAME", "usip.db")

# Global settings instance
_settings = None

def get_settings() -> Settings:
    """Get global settings instance"""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings