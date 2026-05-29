"""
PidGenX.dll 调用模块
用于验证微软产品密钥的有效性
注意: 此模块仅在Windows上可用
"""

import os
import sys
import ctypes
import tempfile
import logging
from typing import Optional, Tuple
from pathlib import Path

from .models import CheckResult

logger = logging.getLogger(__name__)

# PidGenX DLL 函数签名
# int PidGenX(
#   LPCSTR ProductKey,      // 产品密钥
#   LPCSTR PkeyPath,        // pkeyconfig.xrm-ms 路径
#   LPCSTR MSPID,           // MSPID
#   LPCSTR oemId,           // OEM ID (可以为NULL)
#   LPBYTE ProductID,       // 产品ID输出缓冲区 (0x32字节)
#   LPBYTE DigitalProductID,// 数字产品ID输出缓冲区 (0xA4字节)
#   LPBYTE DigitalProductID4// 数字产品ID4输出缓冲区 (0x04F8字节)
# )

# 返回值:
# 0 = 成功
# -2147024809 (0x80070057) = 参数错误
# -1979645695 (0x8A010101) = 无效密钥
# -2147024894 (0x80070002) = 文件未找到


class PidGenX:
    """PidGenX DLL 封装类"""
    
    # 缓冲区大小
    PID_SIZE = 0x32      # 50字节
    DPID_SIZE = 0xA4     # 164字节
    DPID4_SIZE = 0x04F8  # 1272字节
    
    # 返回码
    SUCCESS = 0
    INVALID_ARGUMENTS = -2147024809
    INVALID_KEY = -1979645695
    FILE_NOT_FOUND = -2147024894
    
    def __init__(self, dll_path: Optional[str] = None):
        """
        初始化PidGenX
        
        Args:
            dll_path: pidgenx.dll的路径，如果不指定则在当前目录和PATH中查找
        """
        self.dll = None
        self.dll_path = dll_path
        self._is_windows = sys.platform == 'win32'
        
        if not self._is_windows:
            logger.warning("PidGenX 仅在Windows平台上可用")
            return
            
        self._load_dll(dll_path)
    
    def _load_dll(self, dll_path: Optional[str] = None):
        """加载DLL"""
        if not self._is_windows:
            return
            
        search_paths = []
        
        if dll_path:
            search_paths.append(dll_path)
        
        # 添加搜索路径
        search_paths.extend([
            os.path.join(os.getcwd(), "pidgenx.dll"),
            os.path.join(os.path.dirname(__file__), "..", "pidgenx.dll"),
            "pidgenx.dll",  # PATH中查找
        ])
        
        for path in search_paths:
            if os.path.exists(path):
                try:
                    self.dll = ctypes.CDLL(path)
                    self.dll_path = path
                    
                    # 设置函数签名
                    self.dll.PidGenX.argtypes = [
                        ctypes.c_wchar_p,  # ProductKey
                        ctypes.c_wchar_p,  # PkeyPath
                        ctypes.c_wchar_p,  # MSPID
                        ctypes.c_wchar_p,  # oemId
                        ctypes.c_char_p,  # ProductID (buffer)
                        ctypes.c_char_p,  # DigitalProductID (buffer)
                        ctypes.c_char_p,  # DigitalProductID4 (buffer)
                    ]
                    self.dll.PidGenX.restype = ctypes.c_int
                    
                    logger.info(f"成功加载 PidGenX DLL: {path}")
                    return
                except Exception as e:
                    logger.warning(f"加载DLL失败 {path}: {e}")
                    continue
        
        logger.warning("未找到 pidgenx.dll")
    
    @property
    def is_available(self) -> bool:
        """检查DLL是否可用"""
        return self.dll is not None
    
    def _get_string(self, data: bytes, offset: int) -> str:
        """从字节数组中提取null终止的字符串"""
        if offset >= len(data):
            return ""
        
        end = offset
        while end < len(data) - 1:
            if data[end] == 0 and data[end + 1] == 0:
                break
            end += 1
        
        try:
            return data[offset:end].decode('ascii', errors='ignore').replace('\x00', '')
        except:
            return ""
    
    def check_key(self, product_key: str, pkeyconfig_path: str, 
                  mspid: str = "03612") -> CheckResult:
        """
        验证产品密钥
        
        Args:
            product_key: 产品密钥 (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX)
            pkeyconfig_path: pkeyconfig.xrm-ms文件路径
            mspid: MSPID，默认为"03612"
            
        Returns:
            CheckResult对象
        """
        result = CheckResult(product_key=product_key)
        
        if not self.is_available:
            result.is_error = True
            result.error_message = "PidGenX DLL不可用 (仅支持Windows平台)"
            return result
        
        if not os.path.exists(pkeyconfig_path):
            result.is_error = True
            result.error_message = f"pkeyconfig文件不存在: {pkeyconfig_path}"
            return result
        
        # 准备缓冲区
        pid_buffer = ctypes.create_string_buffer(self.PID_SIZE)
        dpid_buffer = ctypes.create_string_buffer(self.DPID_SIZE)
        dpid4_buffer = ctypes.create_string_buffer(self.DPID4_SIZE)
        
        # 初始化缓冲区头部
        pid_buffer[0] = bytes([self.PID_SIZE])
        dpid_buffer[0] = bytes([self.DPID_SIZE])
        dpid4_buffer[0] = bytes([0xF8])
        dpid4_buffer[1] = bytes([0x04])
        
        try:
            # 调用PidGenX
            ret = self.dll.PidGenX(
                product_key,
                pkeyconfig_path,
                mspid,
                None,  # oemId
                pid_buffer,
                dpid_buffer,
                dpid4_buffer
            )
            
            if ret == self.SUCCESS:
                # 解析结果
                pid_data = pid_buffer.raw
                dpid4_data = dpid4_buffer.raw
                
                result.product_id = self._get_string(pid_data, 0x0000)
                result.ep_id = self._get_string(dpid4_data, 0x0008)
                result.key_sku = self._get_string(dpid4_data, 0x0088)
                result.edition_id = self._get_string(dpid4_data, 0x0118)
                result.part_num = self._get_string(dpid4_data, 0x0378)
                result.license_type = self._get_string(dpid4_data, 0x03F8)
                result.license_channel = self._get_string(dpid4_data, 0x0478)
                
                # 提取CryptoID
                try:
                    eid = result.ep_id
                    if len(eid) >= 11:
                        cid = int(eid[6:11])
                        result.crypto_id = str(cid)
                except:
                    pass
                    
            elif ret == self.INVALID_ARGUMENTS:
                result.is_error = True
                result.error_message = "参数错误"
            elif ret == self.INVALID_KEY:
                result.is_error = True
                result.error_message = "无效的密钥"
            elif ret == self.FILE_NOT_FOUND:
                result.is_error = True
                result.error_message = "pkeyconfig.xrm-ms文件未找到"
            else:
                result.is_error = True
                result.error_message = f"未知错误: {ret}"
                
        except Exception as e:
            result.is_error = True
            result.error_message = f"调用PidGenX时发生异常: {str(e)}"
            logger.exception("PidGenX调用异常")
        
        return result
