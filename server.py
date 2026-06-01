"""
KeyCheck API - 完整版
支持产品密钥验证和激活次数查询
"""

import os
import sys
import hmac
import hashlib
import base64
import logging
import re
import xml.etree.ElementTree as ET
from typing import Optional, Dict, Any, List
from datetime import datetime
import platform

import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 初始化数据库
try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from keycheck.db import init_db
    init_db()
except Exception as e:
    print(f"Failed to initialize database: {e}")

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 创建Flask应用
app = Flask(__name__)
CORS(app)

# Microsoft激活服务器HMAC密钥
MS_HMAC_KEY = bytes([
    0xfe, 0x31, 0x98, 0x75, 0xfb, 0x48, 0x84, 0x86,
    0x9c, 0xf3, 0xf1, 0xce, 0x99, 0xa8, 0x90, 0x64,
    0xab, 0x57, 0x1f, 0xca, 0x47, 0x04, 0x50, 0x58,
    0x30, 0x24, 0xe2, 0x14, 0x62, 0x87, 0x79, 0xa0
])

# 激活服务器URL
ACTIVATION_URL = "https://activation.sls.microsoft.com/BatchActivation/BatchActivation.asmx"

# 密钥格式正则表达式
KEY_PATTERN = re.compile(r'^[BCDFGHJKMPQRTVWXY2-9N]{5}-[BCDFGHJKMPQRTVWXY2-9N]{5}-[BCDFGHJKMPQRTVWXY2-9N]{5}-[BCDFGHJKMPQRTVWXY2-9N]{5}-[BCDFGHJKMPQRTVWXY2-9N]{5}$')

# EPID格式正则表达式 (更灵活的匹配)
# 格式: XXXXX-XXXXX-XXX-XXXXXX-XX-XXXX-XXXXX.XXXXX-XXXXXXX
# 示例: 03612-03390-000-000000-03-2052-19041.0000-0592024
EPID_PATTERN = re.compile(r'^\d{5}-\d{5}-\d{3}-\d{6}-\d{2}-\d{4}-\d+\.\d+-\d+$')


def is_product_key(text: str) -> bool:
    """检查是否是产品密钥格式"""
    return bool(KEY_PATTERN.match(text.upper().strip()))


def is_epid(text: str) -> bool:
    """检查是否是EPID格式"""
    return bool(EPID_PATTERN.match(text.strip()))


def get_epid_prefix() -> str:
    """根据系统获取EPID前缀"""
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
    """修复EPID格式"""
    if epid.startswith("XXXXX"):
        return get_epid_prefix() + epid[5:]
    return epid


def query_activation_count(epid: str) -> Dict[str, Any]:
    """
    通过EPID查询激活次数
    
    Args:
        epid: 扩展产品ID
        
    Returns:
        包含查询结果的字典
    """
    result = {
        "epid": epid,
        "remaining_count": None,
        "is_blocked": False,
        "error_code": None,
        "error_message": None
    }
    
    try:
        # 尝试导入db缓存逻辑
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from keycheck.db import get_cached_epid, save_cached_epid
        
        # 修复EPID
        epid = fix_epid(epid)
        result["epid"] = epid
        
        # 优先读取12小时内有效缓存
        cached = get_cached_epid(epid, max_age_hours=12)
        if cached:
            logger.info(f"使用缓存的剩余次数结果: EPID={epid}, Count={cached.get('remaining_count')}")
            result["remaining_count"] = cached.get("remaining_count")
            result["is_blocked"] = bool(cached.get("is_blocked"))
            result["error_code"] = cached.get("error_code")
            result["error_message"] = cached.get("error_message")
            return result
        
        # 构建激活请求XML
        request_xml = f'<ActivationRequest xmlns="http://www.microsoft.com/DRM/SL/BatchActivationRequest/1.0"><VersionNumber>2.0</VersionNumber><RequestType>2</RequestType><Requests><Request><PID>{epid}</PID></Request></Requests></ActivationRequest>'
        
        # 转换为UTF-16 LE字节数组
        request_bytes = request_xml.encode('utf-16-le')
        
        # 计算HMAC-SHA256摘要
        digest = hmac.new(MS_HMAC_KEY, request_bytes, hashlib.sha256).digest()
        
        # Base64编码
        digest_b64 = base64.b64encode(digest).decode('ascii')
        request_b64 = base64.b64encode(request_bytes).decode('ascii')
        
        # 构建SOAP请求
        soap_request = f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><BatchActivate xmlns="http://www.microsoft.com/BatchActivationService"><request><Digest>{digest_b64}</Digest><RequestXml>{request_b64}</RequestXml></request></BatchActivate></soap:Body></soap:Envelope>'
        
        # 发送HTTP请求
        headers = {
            'Content-Type': 'text/xml; charset="utf-8"',
            'SOAPAction': 'http://www.microsoft.com/BatchActivationService/BatchActivate',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        
        resp = requests.post(ACTIVATION_URL, data=soap_request.encode('utf-8'), 
                           headers=headers, timeout=30, verify=False)
        
        if resp.status_code != 200:
            result["error_message"] = f"服务器返回错误状态码: {resp.status_code}"
            return result
        
        # 解析响应
        root = ET.fromstring(resp.text)
        
        # 查找ResponseXml元素
        response_xml_elem = None
        for elem in root.iter():
            if 'ResponseXml' in elem.tag:
                response_xml_elem = elem
                break
        
        if response_xml_elem is None:
            result["error_message"] = "无法解析服务器响应"
            return result
        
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
                result["error_code"] = error_code
                break
                
        # 查找激活剩余次数
        count_found = False
        for elem in inner_root.iter():
            if 'ActivationRemaining' in elem.tag:
                count_found = True
                try:
                    count = int(elem.text)
                    if count < 0:
                        if error_code == "0x67" or error_code == "0xC004C020":
                            result["remaining_count"] = 0
                            result["is_blocked"] = True
                            result["error_message"] = f"密钥已封禁或次数耗尽 ({error_code})"
                        else:
                            result["error_message"] = f"错误代码: {error_code}"
                    else:
                        result["remaining_count"] = count
                except ValueError:
                    result["error_message"] = f"无法解析激活次数: {elem.text}"
                break
                
        if not count_found:
            if error_code:
                result["error_message"] = f"服务器返回错误: {error_code}"
            else:
                result["error_message"] = "未找到激活次数信息"
                
        # 成功完成一次完整的查询逻辑后，缓存到SQLite中
        if not result.get("error_message") and not result.get("error_code"):
            save_cached_epid(
                epid,
                result.get("remaining_count"),
                result.get("is_blocked", False),
                result.get("error_code"),
                result.get("error_message")
            )
        
    except requests.RequestException as e:
        result["error_message"] = f"网络请求失败: {str(e)}"
    except Exception as e:
        logger.error(f"查询激活次数失败: {str(e)}", exc_info=True)
        result["error_message"] = f"发生异常: {str(e)}"
        
    return result


def query_by_product_key(product_key: str) -> Dict[str, Any]:
    """
    通过产品密钥查询激活次数
    
    由于跨平台限制，此函数返回提示信息
    
    Args:
        product_key: 产品密钥
        
    Returns:
        查询结果
    """
    result = {
        "product_key": product_key.upper(),
        "input_type": "product_key",
        "remaining_count": None,
        "is_blocked": False,
        "error_code": None,
        "error_message": None,
        "epid": None,
        "suggestion": None
    }
    
    # 检查是否在Windows上
    if platform.system() == 'Windows':
        try:
            # 尝试导入pidgenx和db模块
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from keycheck.pidgenx import PidGenX
            from keycheck.config_parser import get_config_parser
            from keycheck.db import get_cached_key, save_cached_key
            
            # 首先检查是否有缓存的EPID，如果有，直接跳过计算以防止掉次数
            cached_key = get_cached_key(product_key.upper())
            if cached_key and cached_key.get("epid"):
                logger.info(f"使用缓存的EPID进行查询，跳过PidGenX验证: {cached_key['epid']}")
                result["epid"] = cached_key["epid"]
                result["product_name"] = cached_key.get("product_name")
                result["description"] = cached_key.get("product_name")
                result["license_type"] = cached_key.get("license_type")
                result["sub_type"] = cached_key.get("sub_type", "")
                
                activation_result = query_activation_count(cached_key["epid"])
                result.update(activation_result)
                return result

            pidgenx = PidGenX()
            if pidgenx.is_available:
                config_parser = get_config_parser()
                configs = config_parser.get_all_configs()
                
                for config in configs:
                    pkeyconfig_path = config_parser.get_pkeyconfig_path(config)
                    if os.path.exists(pkeyconfig_path):
                        check_result = pidgenx.check_key(product_key, pkeyconfig_path)
                        if not check_result.is_error and check_result.ep_id:
                            # 成功计算出EPID，保存到数据库缓存，下次查询就复用它
                            save_cached_key(
                                product_key.upper(),
                                check_result.ep_id,
                                check_result.product_name,
                                check_result.license_type,
                                check_result.part_num
                            )
                            
                            result["epid"] = check_result.ep_id
                            result["product_name"] = check_result.product_name
                            result["description"] = check_result.product_name
                            result["license_type"] = check_result.license_type
                            result["sub_type"] = check_result.part_num
                            
                            # 使用EPID查询激活次数
                            activation_result = query_activation_count(check_result.ep_id)
                            result.update(activation_result)
                            return result
                
                result["error_message"] = "密钥无效或证书不匹配"
                return result
            else:
                result["error_message"] = "PidGenX DLL不可用"
                result["suggestion"] = "请将pidgenx.dll放在程序目录下"
                return result
        except Exception as e:
            result["error_message"] = f"验证密钥时出错: {str(e)}"
            return result
    else:
        # 非Windows系统
        result["error_message"] = "无法直接通过产品密钥查询，需要Windows环境"
        result["suggestion"] = """请使用以下方式获取EPID后查询:

1. 在Windows电脑上运行命令:
   slmgr.vbs /dlv
   
2. 找到"产品密钥通道"或"扩展产品ID"字段

3. 使用获取到的EPID调用API:
   curl -X POST http://服务器地址:5000/api/query \\
     -H "Content-Type: application/json" \\
     -d '{"epid": "获取到的EPID"}'

示例EPID格式:
03612-03390-000-000000-03-2052-19041.0000-0592024"""
        return result


@app.route('/')
def index():
    """首页"""
    return jsonify({
        "name": "KeyCheck API",
        "version": "2.1.0",
        "description": "微软产品密钥/EPID激活次数查询工具",
        "platform": platform.system(),
        "endpoints": {
            "POST /api/query": "查询激活次数 (支持产品密钥或EPID)",
            "POST /api/query/batch": "批量查询",
            "POST /api/check": "验证产品密钥 (需要Windows)",
            "GET /api/health": "健康检查",
            "GET /api/help": "使用帮助"
        }
    })


@app.route('/api/health')
def health():
    """健康检查"""
    return jsonify({
        "status": "ok",
        "platform": platform.system(),
        "pidgenx_available": platform.system() == 'Windows'
    })


@app.route('/api/help')
def help_page():
    """使用帮助"""
    return jsonify({
        "title": "KeyCheck API 使用帮助",
        "supported_inputs": {
            "product_key": {
                "format": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
                "example": "XBW6K-7NMDB-789PX-2JD8P-8XCKM",
                "note": "需要Windows环境验证密钥"
            },
            "epid": {
                "format": "XXXXX-XXXXX-XXX-XXXXXXX-XX-XXXX-XXXXX.XXXXX-XXXXXX",
                "example": "03612-03390-000-000000-03-2052-19041.0000-0592024",
                "note": "可直接查询，无需Windows"
            }
        },
        "how_to_get_epid": [
            "1. 在Windows上打开命令提示符(管理员)",
            "2. 运行: slmgr.vbs /dlv",
            "3. 查找'扩展产品ID'字段"
        ],
        "api_examples": {
            "curl": {
                "epid_query": 'curl -X POST http://localhost:5000/api/query -H "Content-Type: application/json" -d \'{"epid": "03612-03390-000-000000-03-2052-19041.0000-0592024"}\'',
                "product_key_query": 'curl -X POST http://localhost:5000/api/query -H "Content-Type: application/json" -d \'{"key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"}\''
            }
        }
    })


@app.route('/api/query', methods=['POST'])
def query():
    """
    查询激活次数
    
    支持两种输入格式:
    1. 产品密钥: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
    2. EPID: 03612-03390-000-000000-03-2052-19041.0000-0592024
    """
    try:
        data = request.get_json() or {}
        
        # 获取输入 (支持多种参数名)
        input_value = data.get('key') or data.get('epid') or data.get('product_key') or data.get('k', '')
        input_value = input_value.strip()
        
        if not input_value:
            return jsonify({
                "success": False,
                "error": "缺少参数，请提供 key、epid 或 product_key",
                "help": "访问 /api/help 查看使用说明"
            }), 400
        
        # 判断输入类型并查询
        if is_epid(input_value):
            result = query_activation_count(input_value)
            result["input_type"] = "epid"
            result["input"] = input_value
        elif is_product_key(input_value):
            result = query_by_product_key(input_value)
            result["input"] = input_value
        else:
            return jsonify({
                "success": False,
                "error": "输入格式不正确",
                "input": input_value,
                "expected_formats": {
                    "product_key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
                    "epid": "03612-03390-000-000000-03-2052-19041.0000-0592024"
                }
            }), 400
        
        import datetime
        bj_tz = datetime.timezone(datetime.timedelta(hours=8))
        query_time = datetime.datetime.now(bj_tz).strftime('%d/%m/%Y %H:%M:%S (GMT+8)')
        
        # 构建响应
        response = {
            "success": True,
            "result": result,
            "time": query_time
        }
        
        # 添加摘要信息
        if result.get('remaining_count') is not None:
            response["summary"] = f"剩余激活次数: {result['remaining_count']}"
        elif result.get('is_blocked'):
            response["summary"] = "密钥已被阻止"
        elif result.get('error_message'):
            response["summary"] = result['error_message']
        
        return jsonify(response)
            
    except Exception as e:
        logger.exception("查询失败")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500


@app.route('/api/query/batch', methods=['POST'])
def query_batch():
    """
    批量查询激活次数
    
    请求参数 (JSON):
        keys: 密钥或EPID数组 (必填)
    """
    try:
        data = request.get_json() or {}
        keys = data.get('keys') or data.get('epids') or data.get('product_keys', [])
        
        if not keys or not isinstance(keys, list):
            return jsonify({
                "success": False,
                "error": "缺少参数 keys"
            }), 400
        
        results = []
        for key in keys[:50]:
            if isinstance(key, str) and key.strip():
                key = key.strip()
                
                if is_epid(key):
                    result = query_activation_count(key)
                    result["input_type"] = "epid"
                    result["input"] = key
                elif is_product_key(key):
                    result = query_by_product_key(key)
                    result["input"] = key
                else:
                    result = {
                        "input": key,
                        "input_type": "unknown",
                        "error_message": "格式不正确"
                    }
                
                results.append(result)
        
        # 统计
        success_count = sum(1 for r in results if r.get('remaining_count') is not None)
        blocked_count = sum(1 for r in results if r.get('is_blocked'))
        error_count = len(results) - success_count - blocked_count
        
        return jsonify({
            "success": True,
            "count": len(results),
            "statistics": {
                "success": success_count,
                "blocked": blocked_count,
                "error": error_count
            },
            "results": results
        })
        
    except Exception as e:
        logger.exception("批量查询失败")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='KeyCheck API - 查询激活次数')
    parser.add_argument('--host', default='0.0.0.0', help='监听地址')
    parser.add_argument('--port', type=int, default=5000, help='监听端口')
    parser.add_argument('--debug', action='store_true', help='调试模式')
    parser.add_argument('--key', help='直接查询密钥或EPID (命令行模式)')
    
    args = parser.parse_args()
    
    # 命令行查询模式
    if args.key:
        key = args.key.strip()
        print(f"输入: {key}")
        
        if is_epid(key):
            print("类型: EPID")
            result = query_activation_count(key)
        elif is_product_key(key):
            print("类型: 产品密钥")
            result = query_by_product_key(key)
        else:
            print("错误: 格式不正确")
            print("支持的格式:")
            print("  产品密钥: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
            print("  EPID: 03612-03390-000-000000-03-2052-19041.0000-0592024")
            return
        
        import datetime
        bj_tz = datetime.timezone(datetime.timedelta(hours=8))
        query_time = datetime.datetime.now(bj_tz).strftime('%d/%m/%Y %H:%M:%S (GMT+8)')
        
        print(f"\nKey: {result.get('product_key', key)}")
        if result.get('product_name'):
            print(f"Description: {result['product_name']}")
        if result.get('sub_type'):
            print(f"SubType: {result['sub_type']}")
        if result.get('license_type'):
            print(f"LicenseType: {result['license_type']}")
            
        if result.get('is_blocked'):
            print("MAKCount: 0 (已阻止)")
        elif result.get('remaining_count') is not None:
            print(f"MAKCount: {result['remaining_count']}")
        elif result.get('error_code'):
            print(f"MAKCount: Error ({result.get('error_code')} - {result.get('error_message')})")
        elif result.get('error_message'):
            print(f"MAKCount: Error ({result['error_message']})")
        
        print(f"Time: {query_time}")
        
        if result.get('suggestion'):
            print(f"\n{result.get('suggestion')}")
        return
    
    # 启动服务器
    logger.info(f"启动 KeyCheck API 服务器...")
    logger.info(f"监听地址: {args.host}:{args.port}")
    logger.info(f"当前平台: {platform.system()}")
    
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == '__main__':
    main()
