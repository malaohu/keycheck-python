"""
KeyCheck 命令行工具
用于快速查询密钥激活次数
"""

import os
import sys
import argparse
import logging
from typing import List

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keycheck.checker import KeyChecker
from keycheck.activation import get_remaining_activations

# 配置日志
logging.basicConfig(
    level=logging.WARNING,
    format='%(levelname)s: %(message)s'
)


def print_result(result, verbose=False):
    """打印检测结果"""
    print("\n" + "=" * 60)
    
    if result.is_error:
        print(f"错误: {result.error_message}")
        print(f"密钥: {result.product_key}")
        return
    
    print(f"产品密钥: {result.product_key}")
    print(f"证书配置: {result.key_config}")
    print(f"产品名称: {result.product_name}")
    print(f"版本类型: {result.edition_id}")
    print(f"许可证类型: {result.license_type}")
    print(f"激活次数: {result.active_count}")
    
    if verbose:
        print(f"产品ID: {result.product_id}")
        print(f"高级PID: {result.ep_id}")
        print(f"SKU ID: {result.key_sku}")
        print(f"部分号码: {result.part_num}")
        print(f"许可证通道: {result.license_channel}")


def check_epid(epid: str):
    """直接通过EPID查询激活次数"""
    print(f"查询EPID: {epid}")
    response = get_remaining_activations(epid)
    
    if response.is_blocked:
        print(f"结果: 0 (已阻止)")
    elif response.remaining_count is not None:
        print(f"剩余激活次数: {response.remaining_count}")
    elif response.error_code:
        print(f"错误代码: {response.error_code}")
        print(f"错误信息: {response.error_message}")
    else:
        print(f"查询失败: {response.error_message}")


def main():
    parser = argparse.ArgumentParser(
        description='KeyCheck - 微软产品密钥检测工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
  %(prog)s --epid "03612-03390-000-000000-03-2052-19041.0000-0592024"
  %(prog)s --epid "06401-03390-000-000000-03-2052-9600.0000-0592024"
  %(prog)s -k XXXXX-XXXXX-XXXXX-XXXXX-XXXXX --cindex 900
        """
    )
    
    parser.add_argument('key', nargs='?', help='产品密钥')
    parser.add_argument('-k', '--key', dest='key2', help='产品密钥')
    parser.add_argument('--epid', help='直接通过EPID查询激活次数')
    parser.add_argument('--cindex', type=int, default=0, 
                        help='证书索引 (0=遍历所有, 900=Office, 901=Windows)')
    parser.add_argument('-v', '--verbose', action='store_true', help='显示详细信息')
    parser.add_argument('--no-count', action='store_true', help='不查询激活次数')
    
    args = parser.parse_args()
    
    # 直接EPID查询模式
    if args.epid:
        check_epid(args.epid)
        return
    
    # 获取密钥
    key = args.key or args.key2
    
    if not key:
        parser.print_help()
        return
    
    # 初始化检查器
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    config_dir = os.path.join(base_dir, "config")
    pkeyconfig_dir = os.path.join(base_dir, "pkeyconfig")
    
    checker = KeyChecker(
        config_dir=config_dir,
        pkeyconfig_dir=pkeyconfig_dir
    )
    
    # 提取密钥
    keys = checker.extract_keys(key)
    
    if not keys:
        print("错误: 未找到有效的密钥")
        return
    
    print(f"找到 {len(keys)} 个密钥")
    
    # 检查每个密钥
    for k in keys:
        result = checker.check_key(k, args.cindex, not args.no_count)
        print_result(result, args.verbose)


if __name__ == '__main__':
    main()
