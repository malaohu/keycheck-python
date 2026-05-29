"""
KeyCheck 简化版 - 仅查询激活次数
不需要PidGenX DLL，可在任何平台运行
"""

import os
import sys
import hmac
import hashlib
import base64
import logging
import xml.etree.ElementTree as ET
from typing import Optional
from datetime import datetime

import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

# 禁用SSL警告 (仅用于测试)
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
import re
KEY_PATTERN = re.compile(r'[BCDFGHJKMPQRTVWXY2-9N]{5}(?:-[BCDFGHJKMPQRTVWXY2-9N]{5}){3}-[BCDFGHJKMPQRTVWXY2-9N]{5}')


def get_epid_prefix() -> str:
    """根据系统获取EPID前缀"""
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
    """修复EPID格式"""
    if epid.startswith("XXXXX"):
        return get_epid_prefix() + epid[5:]
    return epid


def query_activation_count(epid: str) -> dict:
    """
    查询激活次数
    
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
            save_cached_epid(epid, None, False, None, result["error_message"])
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
        save_cached_epid(
            epid,
            result.get("remaining_count"),
            result.get("is_blocked", False),
            result.get("error_code"),
            result.get("error_message")
        )
        
    except requests.RequestException as e:
        result["error_message"] = f"网络请求失败: {str(e)}"
        save_cached_epid(epid, None, False, None, result["error_message"])
    except Exception as e:
        logger.error(f"查询激活次数失败: {str(e)}", exc_info=True)
        result["error_message"] = f"发生异常: {str(e)}"
        save_cached_epid(epid, None, False, None, result["error_message"])
        
    return result


@app.route('/')
def index():
    """首页"""
    return jsonify({
        "name": "KeyCheck Simple API",
        "version": "1.0.0",
        "description": "查询Windows/Office密钥剩余激活次数",
        "endpoints": {
            "/api/query": "POST - 通过EPID查询激活次数",
            "/api/health": "GET - 健康检查"
        }
    })


@app.route('/api/health')
def health():
    """健康检查"""
    return jsonify({"status": "ok"})


@app.route('/api/query', methods=['POST'])
def query():
    """
    通过EPID查询激活次数
    
    请求参数 (JSON):
        epid: 扩展产品ID (必填)
        
    示例EPID格式:
        03612-03390-000-000000-03-2052-19041.0000-0592024
        06401-03390-000-000000-03-2052-9600.0000-0592024
    """
    try:
        data = request.get_json() or {}
        epid = data.get('epid', '').strip()
        
        if not epid:
            return jsonify({
                "success": False,
                "error": "缺少参数 epid"
            }), 400
        
        result = query_activation_count(epid)
        
        return jsonify({
            "success": True,
            "result": result
        })
        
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
        epids: EPID数组 (必填)
    """
    try:
        data = request.get_json() or {}
        epids = data.get('epids', [])
        
        if not epids or not isinstance(epids, list):
            return jsonify({
                "success": False,
                "error": "缺少参数 epids"
            }), 400
        
        results = []
        for epid in epids[:50]:  # 最多50个
            if isinstance(epid, str) and epid.strip():
                result = query_activation_count(epid.strip())
                results.append(result)
        
        return jsonify({
            "success": True,
            "count": len(results),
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
    
    parser = argparse.ArgumentParser(description='KeyCheck Simple - 查询激活次数')
    parser.add_argument('--host', default='0.0.0.0', help='监听地址')
    parser.add_argument('--port', type=int, default=5000, help='监听端口')
    parser.add_argument('--debug', action='store_true', help='调试模式')
    parser.add_argument('--epid', help='直接查询EPID (命令行模式)')
    
    args = parser.parse_args()
    
    # 命令行查询模式
    if args.epid:
        result = query_activation_count(args.epid)
        print(f"\nEPID: {result['epid']}")
        if result['is_blocked']:
            print("结果: 0 (已阻止)")
        elif result['remaining_count'] is not None:
            print(f"剩余激活次数: {result['remaining_count']}")
        elif result['error_code']:
            print(f"错误代码: {result['error_code']}")
            print(f"错误信息: {result['error_message']}")
        else:
            print(f"查询失败: {result['error_message']}")
        return
    
    # 启动服务器
    logger.info(f"启动 KeyCheck Simple API 服务器...")
    logger.info(f"监听地址: {args.host}:{args.port}")
    
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == '__main__':
    main()
