import time
import asyncio
from typing import Dict, Optional, Tuple
from collections import defaultdict, deque
from datetime import datetime, timedelta
from fastapi import HTTPException, Request, status
from app.core.config import get_settings

settings = get_settings()

class RateLimiter:
    def __init__(self):
        # In-memory storage for rate limiting
        self.clients: Dict[str, deque] = defaultdict(deque)
        self.api_keys: Dict[str, deque] = defaultdict(deque)
        self.cleanup_interval = 300  # 5 minutes
        self.last_cleanup = time.time()
    
    def is_rate_limited(self, client_id: str, limit: int = None, window: int = None) -> Tuple[bool, Dict[str, int]]:
        """Check if client is rate limited"""
        if limit is None:
            limit = settings.rate_limit_requests
        if window is None:
            window = settings.rate_limit_window
        
        current_time = time.time()
        
        # Clean up old entries periodically
        if current_time - self.last_cleanup > self.cleanup_interval:
            self._cleanup_old_entries(current_time)
            self.last_cleanup = current_time
        
        # Get or create client's request history
        requests = self.clients[client_id]
        
        # Remove old requests outside the window
        while requests and requests[0] <= current_time - window:
            requests.popleft()
        
        # Check if rate limit exceeded
        requests_in_window = len(requests)
        
        if requests_in_window >= limit:
            # Calculate retry after
            oldest_request = requests[0] if requests else current_time
            retry_after = int(window - (current_time - oldest_request))
            
            return True, {
                "limit": limit,
                "remaining": 0,
                "reset": int(current_time + window),
                "retry_after": retry_after
            }
        
        # Add current request
        requests.append(current_time)
        
        return False, {
            "limit": limit,
            "remaining": limit - requests_in_window - 1,
            "reset": int(current_time + window),
            "retry_after": 0
        }
    
    def is_api_key_limited(self, api_key: str, limit: int = None, window: int = None) -> Tuple[bool, Dict[str, int]]:
        """Check if API key is rate limited"""
        if limit is None:
            limit = settings.rate_limit_requests * 2  # Higher limit for API keys
        if window is None:
            window = settings.rate_limit_window
        
        current_time = time.time()
        
        # Clean up old entries periodically
        if current_time - self.last_cleanup > self.cleanup_interval:
            self._cleanup_old_entries(current_time)
            self.last_cleanup = current_time
        
        # Get or create API key's request history
        requests = self.api_keys[api_key]
        
        # Remove old requests outside the window
        while requests and requests[0] <= current_time - window:
            requests.popleft()
        
        # Check if rate limit exceeded
        requests_in_window = len(requests)
        
        if requests_in_window >= limit:
            # Calculate retry after
            oldest_request = requests[0] if requests else current_time
            retry_after = int(window - (current_time - oldest_request))
            
            return True, {
                "limit": limit,
                "remaining": 0,
                "reset": int(current_time + window),
                "retry_after": retry_after
            }
        
        # Add current request
        requests.append(current_time)
        
        return False, {
            "limit": limit,
            "remaining": limit - requests_in_window - 1,
            "reset": int(current_time + window),
            "retry_after": 0
        }
    
    def _cleanup_old_entries(self, current_time: float):
        """Clean up old entries from all clients"""
        cutoff_time = current_time - settings.rate_limit_window * 2
        
        # Clean up client entries
        clients_to_remove = []
        for client_id, requests in self.clients.items():
            while requests and requests[0] <= cutoff_time:
                requests.popleft()
            
            if not requests:  # Remove empty client entries
                clients_to_remove.append(client_id)
        
        for client_id in clients_to_remove:
            del self.clients[client_id]
        
        # Clean up API key entries
        keys_to_remove = []
        for api_key, requests in self.api_keys.items():
            while requests and requests[0] <= cutoff_time:
                requests.popleft()
            
            if not requests:  # Remove empty API key entries
                keys_to_remove.append(api_key)
        
        for api_key in keys_to_remove:
            del self.api_keys[api_key]
    
    def get_stats(self) -> Dict:
        """Get rate limiter statistics"""
        return {
            "active_clients": len(self.clients),
            "active_api_keys": len(self.api_keys),
            "total_requests": sum(len(requests) for requests in self.clients.values()),
            "total_api_requests": sum(len(requests) for requests in self.api_keys.values()),
            "cleanup_interval": self.cleanup_interval,
            "last_cleanup": self.last_cleanup
        }

# Global rate limiter instance
rate_limiter = RateLimiter()

class RateLimitMiddleware:
    """FastAPI middleware for rate limiting"""
    
    def __init__(self, app):
        self.app = app
    
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        
        # Extract client information
        client_ip = None
        user_agent = None
        
        # Get client IP from various headers
        for header, value in scope.get("headers", []):
            if header == b"x-forwarded-for":
                client_ip = value.decode().split(",")[0].strip()
                break
            elif header == b"x-real-ip":
                client_ip = value.decode()
                break
            elif header == b"user-agent":
                user_agent = value.decode()
        
        # Fallback to client host
        if not client_ip:
            client_ip = scope.get("client", [""])[0]
        
        # Check rate limit
        is_limited, limit_info = rate_limiter.is_rate_limited(client_ip)
        
        if is_limited:
            # Create HTTP response
            response = {
                "type": "http.response.start",
                "status": 429,
                "headers": [
                    [b"content-type", b"application/json"],
                    [b"x-rate-limit-limit", str(limit_info["limit"]).encode()],
                    [b"x-rate-limit-remaining", str(limit_info["remaining"]).encode()],
                    [b"x-rate-limit-reset", str(limit_info["reset"]).encode()],
                    [b"retry-after", str(limit_info["retry_after"]).encode()],
                ],
            }
            
            await send(response)
            
            error_response = {
                "type": "http.response.body",
                "body": b'{"detail": "Rate limit exceeded", "retry_after": ' + str(limit_info["retry_after"]).encode() + b'}',
            }
            
            await send(error_response)
            return
        
        # Add rate limit headers to successful responses
        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                # Add rate limit headers
                headers = list(message.get("headers", []))
                headers.extend([
                    [b"x-rate-limit-limit", str(limit_info["limit"]).encode()],
                    [b"x-rate-limit-remaining", str(limit_info["remaining"]).encode()],
                    [b"x-rate-limit-reset", str(limit_info["reset"]).encode()],
                ])
                message["headers"] = headers
            
            await send(message)
        
        await self.app(scope, receive, send_wrapper)

def check_rate_limit(request: Request):
    """FastAPI dependency for rate limiting"""
    client_ip = request.client.host
    
    # Check for forwarded IP
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()
    
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        client_ip = real_ip
    
    is_limited, limit_info = rate_limiter.is_rate_limited(client_ip)
    
    if is_limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={
                "x-rate-limit-limit": str(limit_info["limit"]),
                "x-rate-limit-remaining": str(limit_info["remaining"]),
                "x-rate-limit-reset": str(limit_info["reset"]),
                "retry-after": str(limit_info["retry_after"]),
            }
        )
    
    return {
        "limit": limit_info["limit"],
        "remaining": limit_info["remaining"],
        "reset": limit_info["reset"],
    }
