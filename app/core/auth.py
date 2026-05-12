import jwt
import bcrypt
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from fastapi import HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import sqlite3
import os
import secrets

from app.core.config import get_settings

settings = get_settings()
security = HTTPBearer()

class AuthManager:
    def __init__(self):
        self.db_name = settings.database_url.replace("sqlite:///", "")
        self.init_auth_tables()
    
    def init_auth_tables(self):
        """Initialize authentication tables"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'analyst',
                is_active BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP,
                api_key TEXT UNIQUE
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                key_name TEXT NOT NULL,
                api_key TEXT UNIQUE NOT NULL,
                permissions TEXT NOT NULL,
                expires_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                api_key_id INTEGER,
                action TEXT NOT NULL,
                resource TEXT,
                ip_address TEXT,
                user_agent TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN DEFAULT 1,
                details TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id),
                FOREIGN KEY (api_key_id) REFERENCES api_keys (id)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def hash_password(self, password: str) -> str:
        """Hash password using bcrypt"""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    def verify_password(self, password: str, hashed: str) -> bool:
        """Verify password against hash"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    
    def create_user(self, username: str, email: str, password: str, role: str = 'analyst') -> bool:
        """Create a new user"""
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            
            password_hash = self.hash_password(password)
            
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            """, (username, email, password_hash, role))
            
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False
    
    def authenticate_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        """Authenticate user and return user data"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, username, email, password_hash, role, is_active
            FROM users WHERE username = ? OR email = ?
        """, (username, username))
        
        user = cursor.fetchone()
        conn.close()
        
        if user and user[5] and self.verify_password(password, user[3]):
            # Update last login
            self.update_last_login(user[0])
            
            return {
                'id': user[0],
                'username': user[1],
                'email': user[2],
                'role': user[4],
                'is_active': user[5]
            }
        
        return None
    
    def update_last_login(self, user_id: int):
        """Update user's last login timestamp"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE users SET last_login = ? WHERE id = ?
        """, (datetime.now(), user_id))
        
        conn.commit()
        conn.close()
    
    def create_access_token(self, user_data: Dict[str, Any]) -> str:
        """Create JWT access token"""
        payload = {
            'sub': user_data['username'],
            'user_id': user_data['id'],
            'role': user_data['role'],
            'exp': datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes),
            'iat': datetime.utcnow()
        }
        
        return jwt.encode(payload, settings.secret_key, algorithm='HS256')
    
    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify JWT token and return payload"""
        try:
            payload = jwt.decode(token, settings.secret_key, algorithms=['HS256'])
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.JWTError:
            return None
    
    def create_api_key(self, user_id: int, key_name: str, permissions: list, expires_days: int = None) -> str:
        """Create API key for user"""
        api_key = f"usip_{secrets.token_urlsafe(32)}"
        
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        expires_at = None
        if expires_days:
            expires_at = datetime.now() + timedelta(days=expires_days)
        
        cursor.execute("""
            INSERT INTO api_keys (user_id, key_name, api_key, permissions, expires_at)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, key_name, api_key, ','.join(permissions), expires_at))
        
        conn.commit()
        conn.close()
        
        return api_key
    
    def verify_api_key(self, api_key: str) -> Optional[Dict[str, Any]]:
        """Verify API key and return user data"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT ak.id, ak.user_id, ak.permissions, ak.expires_at,
                   u.username, u.role, u.is_active
            FROM api_keys ak
            JOIN users u ON ak.user_id = u.id
            WHERE ak.api_key = ? AND u.is_active = 1
        """, (api_key,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            api_key_id, user_id, permissions, expires_at, username, role, is_active = result
            
            # Check if API key has expired
            if expires_at and datetime.now() > datetime.fromisoformat(expires_at):
                return None
            
            return {
                'api_key_id': api_key_id,
                'user_id': user_id,
                'username': username,
                'role': role,
                'permissions': permissions.split(','),
                'is_active': is_active
            }
        
        return None
    
    def log_audit_event(self, user_id: int = None, api_key_id: int = None, 
                      action: str = None, resource: str = None, 
                      ip_address: str = None, user_agent: str = None,
                      success: bool = True, details: str = None):
        """Log audit event"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO audit_logs 
            (user_id, api_key_id, action, resource, ip_address, user_agent, success, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, api_key_id, action, resource, ip_address, user_agent, success, details))
        
        conn.commit()
        conn.close()

# Global auth manager instance
auth_manager = AuthManager()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """FastAPI dependency to get current authenticated user"""
    token = credentials.credentials
    
    # Check if it's an API key or JWT token
    if token.startswith('usip_'):
        user_data = auth_manager.verify_api_key(token)
        if not user_data:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key"
            )
        return user_data
    else:
        # JWT token
        payload = auth_manager.verify_token(token)
        if not payload:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token"
            )
        return payload

def require_permission(permission: str):
    """Decorator to require specific permission"""
    def permission_dependency(current_user: dict = Depends(get_current_user)):
        # For JWT tokens, check role-based permissions
        if 'permissions' not in current_user:
            role = current_user.get('role', 'analyst')
            
            role_permissions = {
                'admin': ['read', 'write', 'delete', 'manage_users', 'train_models'],
                'analyst': ['read', 'write'],
                'viewer': ['read']
            }
            
            user_permissions = role_permissions.get(role, [])
        else:
            # API key permissions
            user_permissions = current_user['permissions']
        
        if permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' required"
            )
        
        return current_user
    
    return permission_dependency

# Initialize default admin user if no users exist
def init_default_admin():
    """Create default admin user if none exists"""
    conn = sqlite3.connect(auth_manager.db_name)
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM users")
    user_count = cursor.fetchone()[0]
    
    conn.close()
    
    if user_count == 0:
        # Create default admin user
        success = auth_manager.create_user(
            username="admin",
            email="admin@usip.local",
            password="admin123",  # Change in production!
            role="admin"
        )
        
        if success:
            print("Default admin user created: admin/admin123 (CHANGE IN PRODUCTION!)")
