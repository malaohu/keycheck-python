#!/bin/bash
# KeyCheck 启动脚本

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

# 检查Python版本
python_version=$(python3 --version 2>&1)
if [ $? -ne 0 ]; then
    echo "错误: 未找到Python3"
    exit 1
fi
echo "Python版本: $python_version"

# 检查依赖
echo "检查依赖..."
pip3 install -q flask flask-cors requests 2>/dev/null

# 显示菜单
echo ""
echo "=========================================="
echo "  KeyCheck - 微软产品密钥检测工具"
echo "=========================================="
echo ""
echo "请选择运行模式:"
echo ""
echo "  1) 简化版API服务器 (推荐，可在任何平台运行)"
echo "  2) 完整版API服务器 (需要Windows平台的pidgenx.dll)"
echo "  3) 命令行工具"
echo "  4) 测试程序"
echo "  5) 退出"
echo ""
read -p "请输入选项 (1-5): " choice

case $choice in
    1)
        echo ""
        echo "启动简化版API服务器..."
        echo "访问 http://localhost:5000 查看API文档"
        echo "按 Ctrl+C 停止服务器"
        echo ""
        python3 simple_app.py
        ;;
    2)
        echo ""
        echo "启动完整版API服务器..."
        echo "访问 http://localhost:5000 查看API文档"
        echo "按 Ctrl+C 停止服务器"
        echo ""
        python3 app.py
        ;;
    3)
        echo ""
        read -p "请输入要检测的密钥或EPID: " input
        if [[ $input == *"-"* ]]; then
            # 检查是否是EPID格式 (包含多个-)
            if [[ $input =~ ^[0-9]{5}-[0-9]{5}-[0-9]{3}-[0-9]{7}- ]]; then
                python3 cli.py --epid "$input"
            else
                python3 cli.py "$input"
            fi
        else
            echo "错误: 输入格式不正确"
        fi
        ;;
    4)
        echo ""
        python3 test.py
        ;;
    5)
        echo "退出"
        exit 0
        ;;
    *)
        echo "无效选项"
        exit 1
        ;;
esac
