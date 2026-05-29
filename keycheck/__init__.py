"""
KeyCheck - Python版本的微软产品密钥检测工具
支持查询Windows/Office剩余激活次数
"""

__version__ = "1.0.0"

from .models import CheckResult, ConfigType
from .activation import get_remaining_activations, check_key_online
from .config_parser import load_config, get_pkeyconfig_path
from .pidgenx import PidGenX
