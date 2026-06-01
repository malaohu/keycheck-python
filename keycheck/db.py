import sqlite3
import os
import datetime
from typing import Dict, Any, Optional

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
DB_PATH = os.path.join(DB_DIR, 'cache.db')

def init_db():
    """初始化数据库表"""
    if not os.path.exists(DB_DIR):
        os.makedirs(DB_DIR)
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # 创建产品密钥缓存表
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS key_cache (
        product_key TEXT PRIMARY KEY,
        epid TEXT,
        product_name TEXT,
        sub_type TEXT,
        license_type TEXT,
        update_time TIMESTAMP
    )
    ''')
    
    # 创建EPID缓存表
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS epid_cache (
        epid TEXT PRIMARY KEY,
        remaining_count INTEGER,
        is_blocked BOOLEAN,
        error_code TEXT,
        error_message TEXT,
        update_time TIMESTAMP
    )
    ''')
    
    conn.commit()
    conn.close()

def get_cached_key(product_key: str) -> Optional[Dict[str, Any]]:
    """获取缓存的密钥信息"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM key_cache WHERE product_key = ?', (product_key,))
    row = cursor.fetchone()
    conn.close()
    
    if row:
        return dict(row)
    return None

def save_cached_key(product_key: str, epid: str, product_name: str = None, license_type: str = None, sub_type: str = None):
    """保存密钥信息到缓存"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # 如果表没有 sub_type 列，尝试添加
    try:
        cursor.execute('ALTER TABLE key_cache ADD COLUMN sub_type TEXT')
    except sqlite3.OperationalError:
        pass
        
    now = datetime.datetime.now()
    cursor.execute('''
    INSERT OR REPLACE INTO key_cache 
    (product_key, epid, product_name, license_type, sub_type, update_time) 
    VALUES (?, ?, ?, ?, ?, ?)
    ''', (product_key, epid, product_name, license_type, sub_type, now))
    
    conn.commit()
    conn.close()

def get_cached_epid(epid: str, max_age_hours: int = 12) -> Optional[Dict[str, Any]]:
    """获取缓存的EPID激活次数信息，如果超过 max_age_hours 则认为过期并返回 None"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM epid_cache WHERE epid = ?', (epid,))
    row = cursor.fetchone()
    conn.close()
    
    if row:
        update_time = datetime.datetime.strptime(row['update_time'], '%Y-%m-%d %H:%M:%S.%f')
        if (datetime.datetime.now() - update_time).total_seconds() < max_age_hours * 3600:
            return dict(row)
    return None

def save_cached_epid(epid: str, remaining_count: Optional[int], is_blocked: bool, 
                     error_code: Optional[str] = None, error_message: Optional[str] = None):
    """保存EPID信息到缓存"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    now = datetime.datetime.now()
    cursor.execute('''
    INSERT OR REPLACE INTO epid_cache 
    (epid, remaining_count, is_blocked, error_code, error_message, update_time) 
    VALUES (?, ?, ?, ?, ?, ?)
    ''', (epid, remaining_count, is_blocked, error_code, error_message, now))
    
    conn.commit()
    conn.close()
