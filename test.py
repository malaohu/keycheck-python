"""
测试脚本 - 测试KeyCheck功能
"""

import os
import sys

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keycheck.activation import get_remaining_activations, fix_epid


def test_epid_query():
    """测试EPID查询功能"""
    print("=" * 60)
    print("测试 EPID 查询功能")
    print("=" * 60)
    
    # 测试用的EPID (示例)
    test_epids = [
        "03612-03390-000-000000-03-2052-19041.0000-0592024",
        "XXXXX-03390-000-000000-03-2052-19041.0000-0592024",  # 需要修复的EPID
    ]
    
    for epid in test_epids:
        print(f"\n查询 EPID: {epid}")
        
        # 修复EPID
        fixed_epid = fix_epid(epid)
        if fixed_epid != epid:
            print(f"修复后 EPID: {fixed_epid}")
        
        # 查询
        result = get_remaining_activations(epid)
        
        print(f"查询结果:")
        print(f"  - EPID: {result.epid}")
        print(f"  - 剩余次数: {result.remaining_count}")
        print(f"  - 已阻止: {result.is_blocked}")
        
        if result.error_code:
            print(f"  - 错误代码: {result.error_code}")
        if result.error_message:
            print(f"  - 错误信息: {result.error_message}")


def test_config_parser():
    """测试配置文件解析"""
    print("\n" + "=" * 60)
    print("测试配置文件解析")
    print("=" * 60)
    
    from keycheck.config_parser import get_config_parser
    
    parser = get_config_parser()
    configs = parser.get_all_configs()
    
    print(f"\n加载了 {len(configs)} 个证书配置:")
    for config in configs[:5]:  # 只显示前5个
        print(f"  - ID: {config.config_id}, 名称: {config.config_name}")
    
    if len(configs) > 5:
        print(f"  ... 还有 {len(configs) - 5} 个配置")


def test_key_format():
    """测试密钥格式验证"""
    print("\n" + "=" * 60)
    print("测试密钥格式验证")
    print("=" * 60)
    
    from keycheck.checker import KeyChecker
    
    checker = KeyChecker()
    
    test_keys = [
        "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",  # 无效格式
        "BCDFG-HJKMP-QRTVW-XY234-6789N",  # 可能有效
        "12345-67890-ABCDE-FGHIJ-KLMNO",  # 包含无效字符
    ]
    
    for key in test_keys:
        is_valid = checker.validate_key_format(key)
        print(f"\n密钥: {key}")
        print(f"格式有效: {is_valid}")


def main():
    """运行所有测试"""
    print("KeyCheck 测试程序")
    print("=" * 60)
    
    # 测试配置解析
    test_config_parser()
    
    # 测试密钥格式
    test_key_format()
    
    # 测试EPID查询 (需要网络)
    print("\n" + "=" * 60)
    print("是否测试EPID查询? (需要网络连接)")
    choice = input("输入 y 继续测试，其他跳过: ").strip().lower()
    
    if choice == 'y':
        test_epid_query()
    else:
        print("跳过EPID查询测试")
    
    print("\n" + "=" * 60)
    print("测试完成!")


if __name__ == '__main__':
    main()
