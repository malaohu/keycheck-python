"""
激活次数查询模块
通过Microsoft激活服务器查询密钥的剩余激活次数
"""

import re
import hmac
import hashlib
import base64
import logging
import xml.etree.ElementTree as ET
from typing import Optional, Tuple
from datetime import datetime

import requests

from .models import ActivationResponse, ErrorCodeCheckResult

logger = logging.getLogger(__name__)

# Microsoft激活服务器HMAC密钥
MS_ACTIVATION_SERVER_HMAC_KEY = bytes([
    0xfe, 0x31, 0x98, 0x75, 0xfb, 0x48, 0x84, 0x86,
    0x9c, 0xf3, 0xf1, 0xce, 0x99, 0xa8, 0x90, 0x64,
    0xab, 0x57, 0x1f, 0xca, 0x47, 0x04, 0x50, 0x58,
    0x30, 0x24, 0xe2, 0x14, 0x62, 0x87, 0x79, 0xa0
])

# 激活请求模板
ACTIVATION_REQUEST_TEMPLATE = '<ActivationRequest xmlns="http://www.microsoft.com/DRM/SL/BatchActivationRequest/1.0"><VersionNumber>2.0</VersionNumber><RequestType>2</RequestType><Requests><Request><PID>{epid}</PID></Request></Requests></ActivationRequest>'

# SOAP请求模板
SOAP_REQUEST_TEMPLATE = '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><BatchActivate xmlns="http://www.microsoft.com/BatchActivationService"><request><Digest>{digest}</Digest><RequestXml>{request_xml}</RequestXml></request></BatchActivate></soap:Body></soap:Envelope>'

# 激活服务器URL
ACTIVATION_SERVER_URL = "https://activation.sls.microsoft.com/BatchActivation/BatchActivation.asmx"

# 错误代码查询请求模板 (ATO_REQ)
ATO_REQ_TEMPLATE = """<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope
    xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/"
    xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
    <soap:Body>
        <RequestSecurityToken
            xmlns="http://schemas.xmlsoap.org/ws/2004/04/security/trust">
            <TokenType>ProductActivation</TokenType>
            <RequestType>http://schemas.xmlsoap.org/ws/2004/04/security/trust/Issue</RequestType>
            <UseKey>
                <Values
                    xmlns:q1="http://schemas.xmlsoap.org/ws/2004/04/security/trust" soapenc:arrayType="q1:TokenEntry[1]">
                    <TokenEntry>
                        <Name>PublishLicense</Name>
                        <Value>{pl_data}</Value>
                    </TokenEntry>
                </Values>
            </UseKey>
            <Claims>
                <Values
                    xmlns:q1="http://schemas.xmlsoap.org/ws/2004/04/security/trust" soapenc:arrayType="q1:TokenEntry[14]">
                    <TokenEntry>
                        <Name>BindingType</Name>
                        <Value>msft:rm/algorithm/hwid/4.0</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>Binding</Name>
                        <Value>{binding}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ProductKey</Name>
                        <Value>{product_key}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ProductKeyType</Name>
                        <Value>msft:rm/algorithm/pkey/2009</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ProductKeyActConfigId</Name>
                        <Value>{act_config_id}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPublic.licenseCategory</Name>
                        <Value>msft:sl/EUL/ACTIVATED/PUBLIC</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPrivate.licenseCategory</Name>
                        <Value>msft:sl/EUL/ACTIVATED/PRIVATE</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPublic.sysprepAction</Name>
                        <Value>rearm</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPrivate.sysprepAction</Name>
                        <Value>rearm</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ClientInformation</Name>
                        <Value>SystemUILanguageId=1033;UserUILanguageId=1033;GeoId=244</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ClientSystemTime</Name>
                        <Value>{client_time}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>ClientSystemTimeUtc</Name>
                        <Value>{client_time_utc}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPublic.secureStoreId</Name>
                        <Value>{store_id}</Value>
                    </TokenEntry>
                    <TokenEntry>
                        <Name>otherInfoPrivate.secureStoreId</Name>
                        <Value>{store_id}</Value>
                    </TokenEntry>
                </Values>
            </Claims>
        </RequestSecurityToken>
    </soap:Body>
</soap:Envelope>"""

# SLActivateProduct 服务器URL
SL_ACTIVATE_PRODUCT_URL = "https://activation.sls.microsoft.com/SLActivateProduct/SLActivateProduct.asmx"


def get_epid_start() -> str:
    """
    根据操作系统版本获取EPID前缀
    """
    import platform
    try:
        version = platform.version()
        build = int(version.split('.')[2]) if len(version.split('.')) > 2 else 0
        
        if build >= 10000:
            return "03612"
        elif build >= 9600:
            return "06401"
        elif build >= 9200:
            return "05426"
        else:
            return "55041"
    except:
        return "03612"


def fix_epid(epid: str) -> str:
    """
    修复EPID格式 - 替换XXXXX为正确的前缀
    """
    if epid.startswith("XXXXX"):
        return get_epid_start() + epid[5:]
    return epid


def get_remaining_activations(epid: str) -> ActivationResponse:
    """
    查询剩余激活次数
    
    Args:
        epid: 扩展产品ID (Extended PID)
        
    Returns:
        ActivationResponse对象
    """
    response = ActivationResponse()
    
    try:
        # 修复EPID
        epid = fix_epid(epid)
        
        # 构建激活请求XML
        activation_request = ACTIVATION_REQUEST_TEMPLATE.format(epid=epid)
        
        # 转换为UTF-16 LE字节数组
        activation_bytes = activation_request.encode('utf-16-le')
        
        # 计算HMAC-SHA256摘要
        digest = hmac.new(
            MS_ACTIVATION_SERVER_HMAC_KEY,
            activation_bytes,
            hashlib.sha256
        ).digest()
        
        # Base64编码
        digest_b64 = base64.b64encode(digest).decode('ascii')
        request_xml_b64 = base64.b64encode(activation_bytes).decode('ascii')
        
        # 构建SOAP请求
        soap_request = SOAP_REQUEST_TEMPLATE.format(
            digest=digest_b64,
            request_xml=request_xml_b64
        )
        
        # 发送HTTP请求
        headers = {
            'Content-Type': 'text/xml; charset="utf-8"',
            'SOAPAction': 'http://www.microsoft.com/BatchActivationService/BatchActivate',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        
        resp = requests.post(
            ACTIVATION_SERVER_URL,
            data=soap_request.encode('utf-8'),
            headers=headers,
            timeout=30
        )
        
        if resp.status_code != 200:
            response.error_message = f"服务器返回错误状态码: {resp.status_code}"
            return response
        
        # 解析响应
        response_xml = resp.text
        
        # 提取ResponseXml
        root = ET.fromstring(response_xml)
        
        # 查找ResponseXml元素
        ns = {
            'soap': 'http://schemas.xmlsoap.org/soap/envelope/',
            'batch': 'http://www.microsoft.com/BatchActivationService'
        }
        
        response_xml_elem = root.find('.//batch:ResponseXml', ns)
        if response_xml_elem is None:
            # 尝试不使用命名空间查找
            for elem in root.iter():
                if 'ResponseXml' in elem.tag:
                    response_xml_elem = elem
                    break
        
        if response_xml_elem is None:
            response.error_message = "无法解析服务器响应"
            return response
        
        # 解码ResponseXml
        inner_xml = response_xml_elem.text
        inner_xml = inner_xml.replace('&gt;', '>').replace('&lt;', '<')
        inner_xml = inner_xml.replace('utf-16', 'utf-8')
        
        # 解析内部XML
        inner_root = ET.fromstring(inner_xml)
        
        # 查找错误信息
        error_code = None
        for elem in inner_root.iter():
            if 'ErrorCode' in elem.tag:
                error_code = elem.text
                break
        
        if error_code:
            if error_code == '0x67':
                response.is_blocked = True
                response.remaining_count = 0
                response.error_code = error_code
                return response
            else:
                response.error_code = error_code
                response.error_message = f"错误代码: {error_code}"
                return response
        
        # 查找剩余激活次数
        for elem in inner_root.iter():
            if 'ActivationRemaining' in elem.tag:
                try:
                    response.remaining_count = int(elem.text)
                    return response
                except ValueError:
                    response.error_message = f"无法解析激活次数: {elem.text}"
                    return response
        
        response.error_message = "未找到激活次数信息"
        return response
        
    except requests.RequestException as e:
        response.error_message = f"网络请求失败: {str(e)}"
        logger.exception("查询激活次数时网络错误")
        return response
    except Exception as e:
        response.error_message = f"查询失败: {str(e)}"
        logger.exception("查询激活次数时发生异常")
        return response


def check_key_online(product_key: str, epid: str, 
                     license_type: str = "") -> str:
    """
    在线查询密钥激活次数
    
    Args:
        product_key: 产品密钥
        epid: 扩展产品ID
        license_type: 许可证类型
        
    Returns:
        激活次数字符串或错误信息
    """
    # 对于MAK密钥，直接查询剩余次数
    if "MAK" in license_type.upper():
        response = get_remaining_activations(epid)
        if response.is_blocked:
            return "0 (Blocked)"
        elif response.remaining_count is not None:
            return str(response.remaining_count)
        elif response.error_code:
            return f"Error: {response.error_code}"
        else:
            return f"Error: {response.error_message}"
    
    # 对于Retail/OEM密钥，尝试消费测试
    if "Retail" in license_type or "OEM" in license_type:
        try:
            result = consume_key_test(product_key, epid)
            if result.status:
                if result.check_result == "Online Key":
                    return "Online Key"
                return result.check_result
            else:
                return result.check_result if result.check_result else "Error"
        except Exception as e:
            logger.exception("消费测试失败")
            return f"Error: {str(e)}"
    
    # 其他类型，直接查询
    response = get_remaining_activations(epid)
    if response.is_blocked:
        return "0 (Blocked)"
    elif response.remaining_count is not None:
        return str(response.remaining_count)
    else:
        return "---"


def generate_binding() -> str:
    """生成随机绑定数据"""
    import os
    # 固定前缀
    binding_prefix = bytes.fromhex("2A0000000100020001000100000000000000010001000100")
    # 随机18字节
    random_bytes = os.urandom(18)
    # 合并并Base64编码
    return base64.b64encode(binding_prefix + random_bytes).decode('ascii')


def consume_key_test(product_key: str, epid: str) -> ErrorCodeCheckResult:
    """
    消费测试密钥 (用于检测Retail/OEM密钥的错误代码)
    
    Args:
        product_key: 产品密钥
        epid: 扩展产品ID
        
    Returns:
        ErrorCodeCheckResult对象
    """
    result = ErrorCodeCheckResult()
    
    try:
        # 简化版本 - 实际实现需要解析pkeyconfig获取更多信息
        # 这里直接返回查询结果
        response = get_remaining_activations(epid)
        
        if response.is_blocked:
            result.check_result = "0 (Blocked)"
            result.return_message = "Key is Blocked"
            result.status = False
        elif response.remaining_count is not None:
            result.check_result = str(response.remaining_count)
            result.return_message = "Success"
            result.status = True
        elif response.error_code:
            result.check_result = response.error_code
            result.return_message = response.error_message
            result.status = False
        else:
            result.check_result = "---"
            result.return_message = response.error_message or "Unknown error"
            result.status = False
            
    except Exception as e:
        result.check_result = ""
        result.return_message = str(e)
        result.status = False
        
    return result
