import os
import shutil
import sqlite3
import json
import gzip
import time
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List, Optional
import tarfile

from app.core.config import get_settings
from app.core.logging import get_logger, log_performance, log_error

settings = get_settings()
logger = get_logger("backup")

class BackupManager:
    """Manage database and application backups"""
    
    def __init__(self):
        self.backup_dir = Path("backups")
        self.backup_dir.mkdir(exist_ok=True)
        
        # Backup configuration
        self.backup_interval = 24 * 60 * 60  # 24 hours
        self.max_backups = 30  # Keep 30 days of backups
        self.compression_enabled = True
        
        # Backup state
        self.last_backup = None
        self.backup_in_progress = False
        self.backup_thread = None
        
        # Start backup scheduler
        self.start_backup_scheduler()
    
    def start_backup_scheduler(self):
        """Start automatic backup scheduler"""
        if settings.backup_enabled:
            self.backup_thread = threading.Thread(target=self._backup_scheduler_loop, daemon=True)
            self.backup_thread.start()
            logger.info("Backup scheduler started")
    
    def _backup_scheduler_loop(self):
        """Main backup scheduling loop"""
        while True:
            try:
                # Check if backup is needed
                if self._should_create_backup():
                    self.create_backup()
                
                # Sleep for 1 hour
                time.sleep(3600)
                
            except Exception as e:
                log_error("backup", e, {"operation": "backup_scheduler_loop"})
                time.sleep(3600)
    
    def _should_create_backup(self) -> bool:
        """Check if a new backup should be created"""
        if self.backup_in_progress:
            return False
        
        if self.last_backup is None:
            return True
        
        # Check if enough time has passed since last backup
        time_since_backup = time.time() - self.last_backup
        return time_since_backup >= self.backup_interval
    
    def create_backup(self, backup_type: str = "scheduled") -> Dict[str, Any]:
        """Create a full backup of the system"""
        if self.backup_in_progress:
            return {"success": False, "message": "Backup already in progress"}
        
        self.backup_in_progress = True
        start_time = time.time()
        
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_name = f"usip_backup_{timestamp}_{backup_type}"
            backup_path = self.backup_dir / backup_name
            backup_path.mkdir(exist_ok=True)
            
            # Backup database
            db_backup_result = self._backup_database(backup_path)
            
            # Backup configuration
            config_backup_result = self._backup_configuration(backup_path)
            
            # Backup ML models
            models_backup_result = self._backup_models(backup_path)
            
            # Backup logs
            logs_backup_result = self._backup_logs(backup_path)
            
            # Create backup metadata
            metadata = self._create_backup_metadata(
                backup_type, db_backup_result, config_backup_result,
                models_backup_result, logs_backup_result
            )
            
            # Save metadata
            metadata_path = backup_path / "backup_metadata.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            # Compress backup if enabled
            if self.compression_enabled:
                compressed_path = self._compress_backup(backup_path, backup_name)
                # Remove uncompressed backup
                shutil.rmtree(backup_path)
                backup_path = compressed_path
            
            # Update state
            self.last_backup = time.time()
            
            # Clean up old backups
            self._cleanup_old_backups()
            
            duration = time.time() - start_time
            log_performance("backup", "create_backup", duration, 
                          {"backup_type": backup_type, "backup_size": self._get_backup_size(backup_path)})
            
            result = {
                "success": True,
                "backup_path": str(backup_path),
                "backup_type": backup_type,
                "timestamp": timestamp,
                "duration_seconds": round(duration, 2),
                "metadata": metadata
            }
            
            logger.info(f"Backup created successfully: {backup_name}")
            return result
            
        except Exception as e:
            log_error("backup", e, {"backup_type": backup_type})
            return {"success": False, "message": str(e)}
        
        finally:
            self.backup_in_progress = False
    
    def _backup_database(self, backup_path: Path) -> Dict[str, Any]:
        """Backup SQLite database"""
        try:
            db_path = settings.database_url.replace("sqlite:///", "")
            if not os.path.exists(db_path):
                return {"success": False, "message": "Database file not found"}
            
            # Create database backup using SQLite backup command
            backup_db_path = backup_path / "usip.db"
            
            # Use SQLite backup API for consistent backup
            source_conn = sqlite3.connect(db_path)
            backup_conn = sqlite3.connect(str(backup_db_path))
            
            try:
                source_conn.backup(backup_conn)
                result = {"success": True, "path": str(backup_db_path)}
            finally:
                source_conn.close()
                backup_conn.close()
            
            # Also create SQL dump
            sql_dump_path = backup_path / "usip_dump.sql"
            with sqlite3.connect(db_path) as conn:
                with open(sql_dump_path, 'w') as f:
                    for line in conn.iterdump():
                        f.write('%s\n' % line)
            
            result["sql_dump_path"] = str(sql_dump_path)
            return result
            
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _backup_configuration(self, backup_path: Path) -> Dict[str, Any]:
        """Backup configuration files"""
        try:
            config_dir = backup_path / "config"
            config_dir.mkdir(exist_ok=True)
            
            config_files = []
            
            # Backup .env file if it exists
            env_file = Path(".env")
            if env_file.exists():
                env_backup = config_dir / ".env"
                shutil.copy2(env_file, env_backup)
                config_files.append(str(env_backup))
            
            # Backup requirements.txt
            req_file = Path("requirements.txt")
            if req_file.exists():
                req_backup = config_dir / "requirements.txt"
                shutil.copy2(req_file, req_backup)
                config_files.append(str(req_backup))
            
            return {"success": True, "files": config_files}
            
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _backup_models(self, backup_path: Path) -> Dict[str, Any]:
        """Backup ML models"""
        try:
            models_dir = Path(settings.ml_model_path)
            backup_models_dir = backup_path / "models"
            
            if models_dir.exists():
                shutil.copytree(models_dir, backup_models_dir, dirs_exist_ok=True)
                
                # List backed up models
                model_files = []
                for file_path in backup_models_dir.rglob("*"):
                    if file_path.is_file():
                        model_files.append(str(file_path.relative_to(backup_models_dir)))
                
                return {"success": True, "files": model_files}
            else:
                return {"success": True, "files": [], "message": "No models directory found"}
                
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _backup_logs(self, backup_path: Path) -> Dict[str, Any]:
        """Backup log files"""
        try:
            logs_dir = Path("logs")
            backup_logs_dir = backup_path / "logs"
            
            if logs_dir.exists():
                shutil.copytree(logs_dir, backup_logs_dir, dirs_exist_ok=True)
                
                # List backed up logs
                log_files = []
                for file_path in backup_logs_dir.rglob("*"):
                    if file_path.is_file():
                        log_files.append(str(file_path.relative_to(backup_logs_dir)))
                
                return {"success": True, "files": log_files}
            else:
                return {"success": True, "files": [], "message": "No logs directory found"}
                
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _create_backup_metadata(self, backup_type: str, *results) -> Dict[str, Any]:
        """Create backup metadata"""
        return {
            "backup_version": "1.0",
            "backup_type": backup_type,
            "created_at": datetime.now().isoformat(),
            "usip_version": settings.api_version,
            "components": {
                "database": results[0] if len(results) > 0 else {},
                "configuration": results[1] if len(results) > 1 else {},
                "models": results[2] if len(results) > 2 else {},
                "logs": results[3] if len(results) > 3 else {}
            },
            "system_info": self._get_system_info()
        }
    
    def _get_system_info(self) -> Dict[str, Any]:
        """Get system information for backup metadata"""
        try:
            import platform
            import psutil
            
            return {
                "platform": platform.platform(),
                "python_version": platform.python_version(),
                "cpu_count": psutil.cpu_count(),
                "memory_total": psutil.virtual_memory().total,
                "disk_total": psutil.disk_usage('/').total
            }
        except Exception as e:
            return {"error": str(e)}
    
    def _compress_backup(self, backup_path: Path, backup_name: str) -> Path:
        """Compress backup directory"""
        compressed_path = self.backup_dir / f"{backup_name}.tar.gz"
        
        with tarfile.open(compressed_path, 'w:gz') as tar:
            tar.add(backup_path, arcname=backup_name)
        
        return compressed_path
    
    def _get_backup_size(self, backup_path: Path) -> int:
        """Get backup size in bytes"""
        if backup_path.is_file():
            return backup_path.stat().st_size
        elif backup_path.is_dir():
            total_size = 0
            for file_path in backup_path.rglob("*"):
                if file_path.is_file():
                    total_size += file_path.stat().st_size
            return total_size
        return 0
    
    def _cleanup_old_backups(self):
        """Remove old backups exceeding retention limit"""
        try:
            # Get all backup files
            backup_files = []
            
            for file_path in self.backup_dir.glob("usip_backup_*.tar.gz"):
                backup_files.append(file_path)
            
            for dir_path in self.backup_dir.glob("usip_backup_*"):
                if dir_path.is_dir():
                    backup_files.append(dir_path)
            
            # Sort by creation time (oldest first)
            backup_files.sort(key=lambda x: x.stat().st_ctime)
            
            # Remove old backups if we have too many
            if len(backup_files) > self.max_backups:
                files_to_remove = backup_files[:-self.max_backups]
                
                for file_path in files_to_remove:
                    if file_path.is_file():
                        file_path.unlink()
                    elif file_path.is_dir():
                        shutil.rmtree(file_path)
                    
                    logger.info(f"Removed old backup: {file_path.name}")
                    
        except Exception as e:
            log_error("backup", e, {"operation": "cleanup_old_backups"})
    
    def restore_backup(self, backup_path: str) -> Dict[str, Any]:
        """Restore from backup"""
        try:
            backup_path = Path(backup_path)
            
            if not backup_path.exists():
                return {"success": False, "message": "Backup file not found"}
            
            # Extract if compressed
            if backup_path.suffix == ".gz":
                extract_path = self.backup_dir / f"restore_{int(time.time())}"
                extract_path.mkdir(exist_ok=True)
                
                with tarfile.open(backup_path, 'r:gz') as tar:
                    tar.extractall(extract_path)
                
                # Find the actual backup directory
                backup_dirs = [d for d in extract_path.iterdir() if d.is_dir()]
                if not backup_dirs:
                    return {"success": False, "message": "Invalid backup format"}
                
                restore_path = backup_dirs[0]
            else:
                restore_path = backup_path
            
            # Read metadata
            metadata_path = restore_path / "backup_metadata.json"
            if not metadata_path.exists():
                return {"success": False, "message": "Backup metadata not found"}
            
            with open(metadata_path, 'r') as f:
                metadata = json.load(f)
            
            # Restore components
            results = {}
            
            # Restore database
            db_result = self._restore_database(restore_path)
            results["database"] = db_result
            
            # Restore configuration
            config_result = self._restore_configuration(restore_path)
            results["configuration"] = config_result
            
            # Restore models
            models_result = self._restore_models(restore_path)
            results["models"] = models_result
            
            # Clean up extracted files if needed
            if backup_path.suffix == ".gz":
                shutil.rmtree(extract_path)
            
            return {
                "success": True,
                "restored_components": results,
                "metadata": metadata
            }
            
        except Exception as e:
            log_error("backup", e, {"backup_path": backup_path})
            return {"success": False, "message": str(e)}
    
    def _restore_database(self, restore_path: Path) -> Dict[str, Any]:
        """Restore database from backup"""
        try:
            backup_db_path = restore_path / "usip.db"
            if not backup_db_path.exists():
                return {"success": False, "message": "Database backup not found"}
            
            db_path = settings.database_url.replace("sqlite:///", "")
            
            # Create backup of current database
            if os.path.exists(db_path):
                current_backup = Path(f"{db_path}.backup_{int(time.time())}")
                shutil.copy2(db_path, current_backup)
            
            # Restore database
            shutil.copy2(backup_db_path, db_path)
            
            return {"success": True, "message": "Database restored successfully"}
            
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _restore_configuration(self, restore_path: Path) -> Dict[str, Any]:
        """Restore configuration from backup"""
        try:
            config_dir = restore_path / "config"
            if not config_dir.exists():
                return {"success": True, "message": "No configuration to restore"}
            
            # Restore .env file
            env_backup = config_dir / ".env"
            if env_backup.exists():
                shutil.copy2(env_backup, Path(".env"))
            
            return {"success": True, "message": "Configuration restored successfully"}
            
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def _restore_models(self, restore_path: Path) -> Dict[str, Any]:
        """Restore ML models from backup"""
        try:
            backup_models_dir = restore_path / "models"
            if not backup_models_dir.exists():
                return {"success": True, "message": "No models to restore"}
            
            models_dir = Path(settings.ml_model_path)
            models_dir.mkdir(parents=True, exist_ok=True)
            
            # Copy models back
            for item in backup_models_dir.iterdir():
                dest = models_dir / item.name
                if item.is_file():
                    shutil.copy2(item, dest)
                elif item.is_dir():
                    shutil.copytree(item, dest, dirs_exist_ok=True)
            
            return {"success": True, "message": "Models restored successfully"}
            
        except Exception as e:
            return {"success": False, "message": str(e)}
    
    def list_backups(self) -> List[Dict[str, Any]]:
        """List all available backups"""
        backups = []
        
        for file_path in self.backup_dir.glob("usip_backup_*.tar.gz"):
            try:
                # Extract metadata from compressed backup
                with tarfile.open(file_path, 'r:gz') as tar:
                    metadata_file = None
                    for member in tar.getmembers():
                        if member.name.endswith("backup_metadata.json"):
                            metadata_file = member
                            break
                    
                    if metadata_file:
                        f = tar.extractfile(metadata_file)
                        metadata = json.loads(f.read().decode('utf-8'))
                        
                        backups.append({
                            "name": file_path.name,
                            "path": str(file_path),
                            "size": file_path.stat().st_size,
                            "created_at": metadata.get("created_at"),
                            "backup_type": metadata.get("backup_type"),
                            "version": metadata.get("backup_version")
                        })
                    else:
                        backups.append({
                            "name": file_path.name,
                            "path": str(file_path),
                            "size": file_path.stat().st_size,
                            "created_at": file_path.stat().st_ctime,
                            "backup_type": "unknown",
                            "version": "unknown"
                        })
                        
            except Exception as e:
                logger.warning(f"Could not read metadata for backup {file_path.name}: {e}")
        
        # Sort by creation time (newest first)
        backups.sort(key=lambda x: x.get("created_at", 0), reverse=True)
        return backups
    
    def get_backup_stats(self) -> Dict[str, Any]:
        """Get backup system statistics"""
        backups = self.list_backups()
        
        total_size = sum(b["size"] for b in backups)
        latest_backup = backups[0] if backups else None
        
        return {
            "total_backups": len(backups),
            "total_size_bytes": total_size,
            "total_size_gb": round(total_size / (1024**3), 2),
            "latest_backup": latest_backup,
            "last_backup_time": self.last_backup,
            "backup_in_progress": self.backup_in_progress,
            "backup_interval_hours": self.backup_interval / 3600,
            "max_backups": self.max_backups,
            "compression_enabled": self.compression_enabled
        }

# Global backup manager instance
backup_manager = BackupManager()

def get_backup_manager() -> BackupManager:
    """Get global backup manager"""
    return backup_manager

def create_backup(backup_type: str = "scheduled") -> Dict[str, Any]:
    """Create a backup"""
    return backup_manager.create_backup(backup_type)

def restore_backup(backup_path: str) -> Dict[str, Any]:
    """Restore from backup"""
    return backup_manager.restore_backup(backup_path)

def list_backups() -> List[Dict[str, Any]]:
    """List all backups"""
    return backup_manager.list_backups()

def get_backup_stats() -> Dict[str, Any]:
    """Get backup statistics"""
    return backup_manager.get_backup_stats()
