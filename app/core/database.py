import sqlite3
import threading
import time
import queue
import contextlib
from typing import Optional, Dict, Any, List, Tuple
from contextlib import contextmanager
from app.core.config import get_settings
from app.core.logging import get_logger, log_performance, log_error

settings = get_settings()
logger = get_logger("database")

class DatabaseConnection:
    """Database connection wrapper with connection pooling"""
    
    def __init__(self, db_path: str, connection_id: int):
        self.db_path = db_path
        self.connection_id = connection_id
        self.connection = None
        self.last_used = time.time()
        self.in_use = False
        self.lock = threading.Lock()
    
    def connect(self):
        """Establish database connection"""
        if self.connection is None:
            self.connection = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=30.0,
                isolation_level=None  # Autocommit mode
            )
            
            # Enable WAL mode for better concurrency
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.execute("PRAGMA synchronous=NORMAL")
            self.connection.execute("PRAGMA cache_size=10000")
            self.connection.execute("PRAGMA temp_store=MEMORY")
            self.connection.execute("PRAGMA mmap_size=268435456")  # 256MB
            
            # Set busy timeout
            self.connection.execute("PRAGMA busy_timeout=30000")
            
            logger.debug(f"Database connection {self.connection_id} established")
    
    def is_valid(self) -> bool:
        """Check if connection is valid"""
        if self.connection is None:
            return False
        
        try:
            self.connection.execute("SELECT 1")
            return True
        except sqlite3.Error:
            return False
    
    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            self.connection = None
            logger.debug(f"Database connection {self.connection_id} closed")
    
    def touch(self):
        """Update last used timestamp"""
        self.last_used = time.time()

class ConnectionPool:
    """Database connection pool for SQLite"""
    
    def __init__(self, db_path: str, min_connections: int = 2, max_connections: int = 20):
        self.db_path = db_path
        self.min_connections = min_connections
        self.max_connections = max_connections
        self.pool = queue.Queue(maxsize=max_connections)
        self.active_connections: Dict[int, DatabaseConnection] = {}
        self.connection_counter = 0
        self.lock = threading.Lock()
        
        # Initialize minimum connections
        self._initialize_pool()
        
        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_connections, daemon=True)
        self.cleanup_thread.start()
    
    def _initialize_pool(self):
        """Initialize minimum number of connections"""
        for _ in range(self.min_connections):
            conn = self._create_connection()
            if conn:
                self.pool.put(conn)
    
    def _create_connection(self) -> Optional[DatabaseConnection]:
        """Create a new database connection"""
        try:
            with self.lock:
                if len(self.active_connections) >= self.max_connections:
                    logger.warning("Maximum database connections reached")
                    return None
                
                self.connection_counter += 1
                conn = DatabaseConnection(self.db_path, self.connection_counter)
                conn.connect()
                
                if conn.is_valid():
                    self.active_connections[conn.connection_id] = conn
                    logger.debug(f"Created database connection {conn.connection_id}")
                    return conn
                else:
                    logger.error(f"Failed to create valid database connection {conn.connection_id}")
                    return None
                    
        except Exception as e:
            log_error("database", e, {"operation": "create_connection"})
            return None
    
    @contextmanager
    def get_connection(self):
        """Get a connection from the pool"""
        conn = None
        start_time = time.time()
        
        try:
            # Try to get connection from pool
            try:
                conn = self.pool.get(timeout=5.0)
            except queue.Empty:
                # Create new connection if pool is empty
                conn = self._create_connection()
                if conn is None:
                    raise sqlite3.Error("Unable to acquire database connection")
            
            # Validate connection
            if not conn.is_valid():
                logger.warning(f"Invalid connection {conn.connection_id}, creating new one")
                self._remove_connection(conn)
                conn = self._create_connection()
                if conn is None:
                    raise sqlite3.Error("Unable to create valid database connection")
            
            conn.in_use = True
            conn.touch()
            
            yield conn.connection
            
        except Exception as e:
            log_error("database", e, {"operation": "get_connection"})
            raise
        finally:
            if conn:
                conn.in_use = False
                conn.touch()
                
                # Return connection to pool if it's still valid
                if conn.is_valid():
                    try:
                        self.pool.put(conn, timeout=1.0)
                    except queue.Full:
                        # Pool is full, close this connection
                        self._remove_connection(conn)
                else:
                    # Connection is invalid, remove it
                    self._remove_connection(conn)
            
            # Log performance
            duration = time.time() - start_time
            log_performance("database", "get_connection", duration)
    
    def _remove_connection(self, conn: DatabaseConnection):
        """Remove a connection from the pool"""
        with self.lock:
            if conn.connection_id in self.active_connections:
                del self.active_connections[conn.connection_id]
                conn.close()
    
    def _cleanup_connections(self):
        """Cleanup idle connections"""
        while True:
            try:
                time.sleep(60)  # Check every minute
                
                current_time = time.time()
                connections_to_remove = []
                
                with self.lock:
                    # Check active connections
                    for conn_id, conn in list(self.active_connections.items()):
                        if not conn.in_use and (current_time - conn.last_used) > 300:  # 5 minutes
                            connections_to_remove.append(conn)
                
                # Remove idle connections
                for conn in connections_to_remove:
                    self._remove_connection(conn)
                    logger.debug(f"Removed idle connection {conn.connection_id}")
                
                # Ensure minimum connections
                current_pool_size = self.pool.qsize()
                if current_pool_size < self.min_connections:
                    for _ in range(self.min_connections - current_pool_size):
                        conn = self._create_connection()
                        if conn:
                            self.pool.put(conn)
                
            except Exception as e:
                log_error("database", e, {"operation": "cleanup_connections"})
    
    def get_stats(self) -> Dict[str, Any]:
        """Get connection pool statistics"""
        with self.lock:
            return {
                "total_connections": len(self.active_connections),
                "available_connections": self.pool.qsize(),
                "active_connections": sum(1 for conn in self.active_connections.values() if conn.in_use),
                "idle_connections": sum(1 for conn in self.active_connections.values() if not conn.in_use),
                "min_connections": self.min_connections,
                "max_connections": self.max_connections
            }
    
    def close_all(self):
        """Close all connections"""
        with self.lock:
            # Close all active connections
            for conn in self.active_connections.values():
                conn.close()
            self.active_connections.clear()
            
            # Clear pool
            while not self.pool.empty():
                try:
                    conn = self.pool.get_nowait()
                    conn.close()
                except queue.Empty:
                    break
            
            logger.info("All database connections closed")

# Global connection pool
_connection_pool: Optional[ConnectionPool] = None

def get_connection_pool() -> ConnectionPool:
    """Get or create the global connection pool"""
    global _connection_pool
    if _connection_pool is None:
        db_path = settings.database_url.replace("sqlite:///", "")
        _connection_pool = ConnectionPool(db_path)
        logger.info("Database connection pool initialized")
    return _connection_pool

@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    pool = get_connection_pool()
    with pool.get_connection() as conn:
        yield conn

def execute_query(query: str, params: Tuple = (), fetch_one: bool = False, 
                fetch_all: bool = True) -> Optional[Any]:
    """Execute a database query with connection pooling"""
    start_time = time.time()
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            
            if fetch_one:
                result = cursor.fetchone()
            elif fetch_all:
                result = cursor.fetchall()
            else:
                result = cursor.rowcount
            
            conn.commit()
            
            # Log performance
            duration = time.time() - start_time
            log_performance("database", "execute_query", duration, 
                          {"query": query[:100], "params": str(params)[:50]})
            
            return result
            
    except Exception as e:
        log_error("database", e, {"query": query, "params": params})
        raise

def execute_many(query: str, params_list: List[Tuple]) -> int:
    """Execute a query multiple times with different parameters"""
    start_time = time.time()
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.executemany(query, params_list)
            conn.commit()
            
            # Log performance
            duration = time.time() - start_time
            log_performance("database", "execute_many", duration,
                          {"query": query[:100], "param_count": len(params_list)})
            
            return cursor.rowcount
            
    except Exception as e:
        log_error("database", e, {"query": query, "param_count": len(params_list)})
        raise

def initialize_database():
    """Initialize database with required tables and indexes"""
    pool = get_connection_pool()
    
    # Create tables
    tables = [
        """
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            timestamp TIMESTAMP NOT NULL,
            user_agent TEXT,
            method TEXT,
            status_code INTEGER,
            response_time REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS ip_baselines (
            ip TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            samples INTEGER DEFAULT 0
        )
        """,
        """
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
        """,
        """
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
        """,
        """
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
        """
    ]
    
    # Create indexes for performance
    indexes = [
        "CREATE INDEX IF NOT EXISTS idx_logs_ip_timestamp ON logs(ip, timestamp)",
        "CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp)",
        "CREATE INDEX IF NOT EXISTS idx_logs_endpoint ON logs(endpoint)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_api_keys_key ON api_keys(api_key)"
    ]
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            
            # Create tables
            for table_sql in tables:
                cursor.execute(table_sql)
            
            # Create indexes
            for index_sql in indexes:
                cursor.execute(index_sql)
            
            conn.commit()
            logger.info("Database initialized successfully")
            
    except Exception as e:
        log_error("database", e, {"operation": "initialize_database"})
        raise

def get_database_stats() -> Dict[str, Any]:
    """Get database statistics"""
    try:
        stats = {}
        
        # Table row counts
        tables = ['logs', 'ip_baselines', 'users', 'api_keys', 'audit_logs']
        for table in tables:
            count = execute_query(f"SELECT COUNT(*) FROM {table}", fetch_one=True)
            stats[f"{table}_count"] = count[0] if count else 0
        
        # Connection pool stats
        pool = get_connection_pool()
        stats.update(pool.get_stats())
        
        # Database file size
        db_path = settings.database_url.replace("sqlite:///", "")
        try:
            import os
            stats["database_size_bytes"] = os.path.getsize(db_path)
        except:
            stats["database_size_bytes"] = 0
        
        return stats
        
    except Exception as e:
        log_error("database", e, {"operation": "get_database_stats"})
        return {}
