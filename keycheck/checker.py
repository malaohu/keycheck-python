"""
密钥检查主模块
整合PidGenX、配置解析、激活次数查询等功能
"""

import re
import logging
from typing import Optional, List
from concurrent.futures import ThreadPoolExecutor, as_completed

from .models import CheckResult, ConfigType
from .pidgenx import PidGenX
from .config_parser import get_config_parser, get_product_description
from .activation import check_key_online

logger = logging.getLogger(__name__)

# 密钥格式正则表达式
KEY_FORMAT = r'([BCDFGHJKMPQRTVWXY2-9N]{5}\-){4}[BCDFGHJKMPQRTVWXY2-9N]{4}[BCDFGHJKMPQRTVWXY2-9]'


class KeyChecker:
    """密钥检查器"""
    
    def __init__(self, config_dir: str = None, pkeyconfig_dir: str = None, 
                 pidgenx_dll_path: str = None):
        """
        初始化密钥检查器
        
        Args:
            config_dir: 配置文件目录
            pkeyconfig_dir: pkeyconfig文件目录
            pidgenx_dll_path: pidgenx.dll路径
        """
        self.config_parser = get_config_parser(config_dir, pkeyconfig_dir)
        self.pidgenx = PidGenX(pidgenx_dll_path)
        
    def validate_key_format(self, key: str) -> bool:
        """验证密钥格式"""
        return bool(re.match(KEY_FORMAT, key.upper()))
    
    def extract_keys(self, text: str) -> List[str]:
        """从文本中提取密钥"""
        matches = re.findall(KEY_FORMAT, text.upper())
        # 重新匹配完整密钥
        keys = re.findall(r'[BCDFGHJKMPQRTVWXY2-9N]{5}(?:-[BCDFGHJKMPQRTVWXY2-9N]{5}){3}-[BCDFGHJKMPQRTVWXY2-9N]{5}', text.upper())
        return list(set(keys))
    
    def check_key(self, product_key: str, config_index: int = 0, 
                  check_count: bool = True) -> CheckResult:
        """
        检查单个密钥
        
        Args:
            product_key: 产品密钥
            config_index: 配置索引 (0=遍历所有, 900=Office, 901=Windows, 其他=指定配置ID)
            check_count: 是否查询激活次数
            
        Returns:
            CheckResult对象
        """
        product_key = product_key.upper().strip()
        
        if not self.validate_key_format(product_key):
            return CheckResult(
                product_key=product_key,
                is_error=True,
                error_message="密钥格式不正确"
            )
        
        # 根据config_index获取要尝试的配置列表
        configs_to_try = self._get_configs_to_try(config_index, product_key)
        
        if not configs_to_try:
            return CheckResult(
                product_key=product_key,
                is_error=True,
                error_message="没有找到匹配的证书配置"
            )
        
        # 尝试每个配置
        for config in configs_to_try:
            pkeyconfig_path = self.config_parser.get_pkeyconfig_path(config)
            
            if not pkeyconfig_path:
                continue
            
            result = self._check_key_with_config(product_key, pkeyconfig_path, config, check_count)
            
            if result and not result.is_error:
                result.key_config = config.config_name
                return result
        
        return CheckResult(
            product_key=product_key,
            is_error=True,
            error_message="密钥错误或者证书不匹配"
        )
    
    def _get_configs_to_try(self, config_index: int, product_key: str) -> List[ConfigType]:
        """获取要尝试的配置列表"""
        all_configs = self.config_parser.get_all_configs()
        
        if config_index == 0:
            # 遍历所有配置
            if 'N' not in product_key:
                # 对于不含N的密钥，先尝试PKEY2005算法的配置(Office)
                office_configs = self.config_parser.get_office_configs()
                windows_configs = self.config_parser.get_windows_configs()
                other_configs = [c for c in all_configs if c not in office_configs and c not in windows_configs]
                return office_configs + windows_configs + other_configs
            else:
                # 对于含N的密钥，按顺序遍历
                return all_configs
                
        elif config_index == 900:
            # Office配置
            office_ids = [12, 13, 14, 15, 16, 18]
            return [c for c in all_configs if c.config_id in office_ids]
            
        elif config_index == 901:
            # Windows配置
            windows_ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 19, 20, 21, 29]
            return [c for c in all_configs if c.config_id in windows_ids]
            
        else:
            # 指定配置ID
            config = self.config_parser.get_config_by_id(config_index)
            return [config] if config else []
    
    def _check_key_with_config(self, product_key: str, pkeyconfig_path: str, 
                               config: ConfigType, check_count: bool) -> Optional[CheckResult]:
        """使用指定配置检查密钥"""
        try:
            # 使用PidGenX检查密钥
            if not self.pidgenx.is_available:
                # 如果PidGenX不可用，返回基本信息
                result = CheckResult(
                    product_key=product_key,
                    is_error=True,
                    error_message="PidGenX DLL不可用，无法验证密钥 (仅支持Windows平台)"
                )
                return result
            
            result = self.pidgenx.check_key(product_key, pkeyconfig_path)
            
            if result.is_error:
                return None
            
            # 获取产品描述
            if result.key_sku and result.edition_id:
                result.product_name = get_product_description(
                    pkeyconfig_path, 
                    "{" + result.key_sku + "}",
                    result.edition_id
                )
            
            # 检测EnterpriseS版本的特殊处理
            if result.edition_id and "EnterpriseS" in result.edition_id:
                if result.part_num:
                    if "TH" in result.part_num:
                        result.product_name += " (LTSB 2015)"
                    elif "RS1" in result.part_num:
                        result.product_name += " (LTSB 2016)"
                    elif "RS5" in result.part_num:
                        result.product_name += " (LTSC 2019)"
                    elif "Vb" in result.part_num:
                        result.product_name += " (LTSC 2021)"
            
            # 检测Office 2010
            if result.product_name and result.product_name.startswith("RTM"):
                result.product_name += " (Office 2010)"
            
            # 查询激活次数
            if check_count and result.ep_id:
                try:
                    result.active_count = check_key_online(
                        product_key,
                        result.ep_id,
                        result.license_type
                    )
                except Exception as e:
                    logger.exception("查询激活次数失败")
                    result.active_count = f"Error: {str(e)}"
            
            return result
            
        except Exception as e:
            logger.exception(f"检查密钥时发生异常: {e}")
            return None
    
    def check_multiple_keys(self, keys: List[str], config_index: int = 0, 
                           check_count: bool = True, max_workers: int = 3) -> List[CheckResult]:
        """
        检查多个密钥
        
        Args:
            keys: 密钥列表
            config_index: 配置索引
            check_count: 是否查询激活次数
            max_workers: 最大并发数
            
        Returns:
            结果列表
        """
        results = []
        
        # 限制密钥数量
        if len(keys) > 50:
            return [CheckResult(
                is_error=True,
                error_message="一次不能检测超过50个Key"
            )]
        
        # 使用线程池并发检查
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_key = {
                executor.submit(self.check_key, key, config_index, check_count): key
                for key in keys
            }
            
            for future in as_completed(future_to_key):
                key = future_to_key[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    results.append(CheckResult(
                        product_key=key,
                        is_error=True,
                        error_message=f"检查失败: {str(e)}"
                    ))
        
        return results
