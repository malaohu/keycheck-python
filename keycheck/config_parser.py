"""
配置文件解析模块
解析PkeyData.xml和pkeyconfig.xrm-ms文件
"""

import os
import base64
import logging
import xml.etree.ElementTree as ET
from typing import List, Optional, Dict, Tuple
from pathlib import Path

from .models import ConfigType

logger = logging.getLogger(__name__)


class ConfigParser:
    """配置文件解析器"""
    
    def __init__(self, config_dir: str = "config", pkeyconfig_dir: str = "pkeyconfig"):
        """
        初始化配置解析器
        
        Args:
            config_dir: 配置文件目录
            pkeyconfig_dir: pkeyconfig文件目录
        """
        self.config_dir = config_dir
        self.pkeyconfig_dir = pkeyconfig_dir
        self.configs: List[ConfigType] = []
        self._load_config()
    
    def _load_config(self):
        """加载配置文件"""
        config_file = os.path.join(self.config_dir, "PkeyData.xml")
        
        if not os.path.exists(config_file):
            logger.error(f"配置文件不存在: {config_file}")
            return
        
        try:
            tree = ET.parse(config_file)
            root = tree.getroot()
            
            self.configs = []
            for config_elem in root.findall('configType'):
                config = ConfigType(
                    config_id=int(config_elem.get('configID', 0)),
                    config_path=config_elem.get('configPath', ''),
                    config_name=config_elem.get('configName', '')
                )
                self.configs.append(config)
            
            logger.info(f"加载了 {len(self.configs)} 个证书配置")
            
        except Exception as e:
            logger.exception(f"加载配置文件失败: {e}")
    
    def get_all_configs(self) -> List[ConfigType]:
        """获取所有配置"""
        return self.configs
    
    def get_config_by_id(self, config_id: int) -> Optional[ConfigType]:
        """根据ID获取配置"""
        for config in self.configs:
            if config.config_id == config_id:
                return config
        return None
    
    def get_pkeyconfig_path(self, config: ConfigType) -> str:
        """获取pkeyconfig文件的完整路径"""
        return os.path.join(self.pkeyconfig_dir, config.config_path)
    
    def find_config_for_key(self, product_key: str) -> List[ConfigType]:
        """
        查找适合指定密钥的配置
        简化版本：返回所有配置，实际使用时会逐一尝试
        """
        # 如果密钥包含N，优先尝试Office配置
        if 'N' in product_key.upper():
            office_configs = [c for c in self.configs if 'Office' in c.config_name or 'office' in c.config_path.lower()]
            other_configs = [c for c in self.configs if c not in office_configs]
            return office_configs + other_configs
        
        # 否则优先尝试Windows配置
        windows_configs = [c for c in self.configs if 'Windows' in c.config_name or 'Win' in c.config_name]
        other_configs = [c for c in self.configs if c not in windows_configs]
        return windows_configs + other_configs
    
    def get_office_configs(self) -> List[ConfigType]:
        """获取Office相关配置"""
        return [c for c in self.configs if 'Office' in c.config_name or 'office' in c.config_path.lower()]
    
    def get_windows_configs(self) -> List[ConfigType]:
        """获取Windows相关配置"""
        return [c for c in self.configs if 'Windows' in c.config_name or 'Win' in c.config_name or 'win' in c.config_path.lower()]


def get_product_description(pkeyconfig_path: str, activation_id: str, edition_id: str) -> str:
    """
    从pkeyconfig文件获取产品描述
    
    Args:
        pkeyconfig_path: pkeyconfig.xrm-ms文件路径
        activation_id: 激活ID
        edition_id: 版本ID
        
    Returns:
        产品描述字符串
    """
    try:
        if not os.path.exists(pkeyconfig_path):
            return "Not Found"
        
        tree = ET.parse(pkeyconfig_path)
        root = tree.getroot()
        
        # 查找infoBin元素
        for elem in root.iter():
            if 'infoBin' in elem.tag and elem.get('name') == 'pkeyConfigData':
                # Base64解码
                config_data = base64.b64decode(elem.text)
                config_xml = config_data.decode('utf-8', errors='ignore')
                
                # 解析配置XML
                config_root = ET.fromstring(config_xml)
                
                # 查找匹配的配置
                for config in config_root.iter():
                    if 'Configuration' in config.tag:
                        act_config_id = ""
                        edition = ""
                        desc = ""
                        
                        for child in config:
                            if 'ActConfigId' in child.tag:
                                act_config_id = child.text or ""
                            elif 'EditionId' in child.tag:
                                edition = child.text or ""
                            elif 'ProductDescription' in child.tag:
                                desc = child.text or ""
                        
                        # 匹配激活ID和版本
                        act_id_clean = activation_id.strip('{}').upper()
                        stored_id_clean = act_config_id.strip('{}').upper()
                        
                        if act_id_clean == stored_id_clean:
                            if edition_id in edition or edition in edition_id:
                                return desc
        
        return "Not Found"
        
    except Exception as e:
        logger.exception(f"获取产品描述失败: {e}")
        return "Not Found"


# 全局配置解析器实例
_config_parser: Optional[ConfigParser] = None


def get_config_parser(config_dir: str = None, pkeyconfig_dir: str = None) -> ConfigParser:
    """获取全局配置解析器"""
    global _config_parser
    
    if _config_parser is None:
        # 默认路径
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
        if config_dir is None:
            config_dir = os.path.join(base_dir, "config")
        if pkeyconfig_dir is None:
            pkeyconfig_dir = os.path.join(base_dir, "pkeyconfig")
        
        _config_parser = ConfigParser(config_dir, pkeyconfig_dir)
    
    return _config_parser


def load_config(config_dir: str = None, pkeyconfig_dir: str = None) -> List[ConfigType]:
    """
    加载配置
    
    Returns:
        配置列表
    """
    parser = get_config_parser(config_dir, pkeyconfig_dir)
    return parser.get_all_configs()


def get_pkeyconfig_path(config_id: int) -> Optional[str]:
    """
    获取指定配置ID的pkeyconfig路径
    
    Args:
        config_id: 配置ID
        
    Returns:
        pkeyconfig文件路径，如果不存在返回None
    """
    parser = get_config_parser()
    config = parser.get_config_by_id(config_id)
    if config:
        return parser.get_pkeyconfig_path(config)
    return None
