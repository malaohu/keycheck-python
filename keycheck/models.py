"""
数据模型定义
"""

from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class ConfigType:
    """证书配置类型"""
    config_id: int
    config_path: str
    config_name: str


@dataclass
class CheckResult:
    """密钥检测结果"""
    product_key: str = ""
    key_config: str = ""
    product_name: str = ""
    edition_id: str = ""
    ep_id: str = ""
    product_id: str = ""
    key_sku: str = ""
    license_type: str = ""
    license_channel: str = ""
    part_num: str = ""
    active_count: str = ""
    is_error: bool = False
    error_message: str = ""
    
    def to_dict(self):
        """转换为字典"""
        return {
            "product_key": self.product_key,
            "key_config": self.key_config,
            "product_name": self.product_name,
            "edition_id": self.edition_id,
            "ep_id": self.ep_id,
            "product_id": self.product_id,
            "key_sku": self.key_sku,
            "license_type": self.license_type,
            "license_channel": self.license_channel,
            "part_num": self.part_num,
            "active_count": self.active_count,
            "is_error": self.is_error,
            "error_message": self.error_message
        }


@dataclass
class ActivationResponse:
    """激活服务器响应"""
    remaining_count: Optional[int] = None
    is_blocked: bool = False
    error_code: Optional[str] = None
    error_message: Optional[str] = None


@dataclass  
class ErrorCodeCheckResult:
    """错误代码检测结果"""
    check_result: str = ""
    return_message: str = ""
    status: bool = False
    config_id: str = ""
