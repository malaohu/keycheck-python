"""
KeyCheck API Server
基于Flask的REST API服务
"""

import os
import sys
import logging
from flask import Flask, request, jsonify
from flask_cors import CORS

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keycheck.checker import KeyChecker
from keycheck.config_parser import get_config_parser

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 创建Flask应用
app = Flask(__name__)
CORS(app)  # 启用CORS

# 初始化密钥检查器
base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
config_dir = os.path.join(base_dir, "config")
pkeyconfig_dir = os.path.join(base_dir, "pkeyconfig")

checker = KeyChecker(
    config_dir=config_dir,
    pkeyconfig_dir=pkeyconfig_dir
)


@app.route('/')
def index():
    """首页"""
    return jsonify({
        "name": "KeyCheck API",
        "version": "1.0.0",
        "description": "微软产品密钥检测工具 - Python版",
        "endpoints": {
            "/api/check": "POST - 检测单个或多个密钥",
            "/api/check/simple": "POST - 简单检测 (仅返回激活次数)",
            "/api/configs": "GET - 获取所有证书配置",
            "/api/health": "GET - 健康检查"
        }
    })


@app.route('/api/health')
def health():
    """健康检查"""
    return jsonify({
        "status": "ok",
        "pidgenx_available": checker.pidgenx.is_available,
        "configs_count": len(checker.config_parser.get_all_configs())
    })


@app.route('/api/configs')
def get_configs():
    """获取所有证书配置"""
    configs = checker.config_parser.get_all_configs()
    return jsonify({
        "configs": [
            {
                "id": c.config_id,
                "name": c.config_name,
                "path": c.config_path
            }
            for c in configs
        ]
    })


@app.route('/api/check', methods=['POST'])
def check_key():
    """
    检测密钥
    
    请求参数 (JSON):
        k: 密钥字符串 (必填)
        cindex: 证书索引 (可选, 默认0=遍历所有)
        check_count: 是否查询激活次数 (可选, 默认true)
        
    返回:
        检测结果
    """
    try:
        # 获取参数
        data = request.get_json() or {}
        key = data.get('k', '').strip()
        cindex = data.get('cindex', 0)
        check_count = data.get('check_count', True)
        
        if not key:
            return jsonify({
                "success": False,
                "error": "参数错误：缺少密钥参数 k"
            }), 400
        
        # 提取密钥
        keys = checker.extract_keys(key)
        
        if not keys:
            return jsonify({
                "success": False,
                "error": "密钥长度不正确或输入的内容里不包含密钥"
            }), 400
        
        # 去重
        keys = list(set(keys))
        
        if len(keys) == 1:
            # 单个密钥
            result = checker.check_key(keys[0], cindex, check_count)
            return jsonify({
                "success": True,
                "mode": "single",
                "result": result.to_dict()
            })
        elif len(keys) > 50:
            return jsonify({
                "success": False,
                "error": "一次不能检测超过50个Key"
            }), 400
        else:
            # 多个密钥
            results = checker.check_multiple_keys(keys, cindex, check_count)
            return jsonify({
                "success": True,
                "mode": "multiple",
                "count": len(results),
                "results": [r.to_dict() for r in results]
            })
            
    except Exception as e:
        logger.exception("检测密钥时发生异常")
        return jsonify({
            "success": False,
            "error": f"服务器内部错误: {str(e)}"
        }), 500


@app.route('/api/check/simple', methods=['POST'])
def check_key_simple():
    """
    简单检测密钥 (仅返回激活次数)
    
    请求参数 (JSON):
        k: 密钥字符串 (必填)
        
    返回:
        简化的检测结果
    """
    try:
        data = request.get_json() or {}
        key = data.get('k', '').strip()
        
        if not key:
            return jsonify({
                "success": False,
                "error": "参数错误：缺少密钥参数 k"
            }), 400
        
        keys = checker.extract_keys(key)
        
        if not keys:
            return jsonify({
                "success": False,
                "error": "密钥格式不正确"
            }), 400
        
        results = []
        for k in keys[:10]:  # 最多检查10个
            result = checker.check_key(k, 0, True)
            results.append({
                "key": result.product_key,
                "product": result.product_name,
                "count": result.active_count,
                "license_type": result.license_type
            })
        
        return jsonify({
            "success": True,
            "results": results
        })
        
    except Exception as e:
        logger.exception("检测密钥时发生异常")
        return jsonify({
            "success": False,
            "error": f"服务器内部错误: {str(e)}"
        }), 500


@app.route('/api/check/batch', methods=['POST'])
def check_keys_batch():
    """
    批量检测密钥
    
    请求参数 (JSON):
        keys: 密钥数组 (必填)
        cindex: 证书索引 (可选)
        
    返回:
        批量检测结果
    """
    try:
        data = request.get_json() or {}
        keys = data.get('keys', [])
        cindex = data.get('cindex', 0)
        
        if not keys or not isinstance(keys, list):
            return jsonify({
                "success": False,
                "error": "参数错误：缺少密钥数组 keys"
            }), 400
        
        # 验证和清理密钥
        valid_keys = []
        for k in keys:
            if isinstance(k, str):
                k = k.strip().upper()
                if checker.validate_key_format(k):
                    valid_keys.append(k)
        
        if not valid_keys:
            return jsonify({
                "success": False,
                "error": "没有提供有效的密钥"
            }), 400
        
        if len(valid_keys) > 50:
            return jsonify({
                "success": False,
                "error": "一次不能检测超过50个Key"
            }), 400
        
        results = checker.check_multiple_keys(valid_keys, cindex, True)
        
        return jsonify({
            "success": True,
            "count": len(results),
            "results": [r.to_dict() for r in results]
        })
        
    except Exception as e:
        logger.exception("批量检测密钥时发生异常")
        return jsonify({
            "success": False,
            "error": f"服务器内部错误: {str(e)}"
        }), 500


def run_server(host='0.0.0.0', port=5000, debug=False):
    """启动服务器"""
    logger.info(f"启动 KeyCheck API 服务器...")
    logger.info(f"配置目录: {config_dir}")
    logger.info(f"证书目录: {pkeyconfig_dir}")
    logger.info(f"PidGenX 可用: {checker.pidgenx.is_available}")
    logger.info(f"加载证书数量: {len(checker.config_parser.get_all_configs())}")
    
    app.run(host=host, port=port, debug=debug)


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description='KeyCheck API Server')
    parser.add_argument('--host', default='0.0.0.0', help='监听地址')
    parser.add_argument('--port', type=int, default=5000, help='监听端口')
    parser.add_argument('--debug', action='store_true', help='调试模式')
    
    args = parser.parse_args()
    
    run_server(args.host, args.port, args.debug)
