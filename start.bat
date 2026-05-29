@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

cd /d "%~dp0"

echo ==========================================
echo   KeyCheck - 微软产品密钥检测工具
echo ==========================================
echo.

:: 检查Python
python --version >nul 2>&1
if errorlevel 1 (
    echo 错误: 未找到Python，请先安装Python 3.7+
    echo 下载地址: https://www.python.org/downloads/
    pause
    exit /b 1
)

:: 安装依赖
echo 检查依赖...
pip install -q flask flask-cors requests 2>nul

echo.
echo 请选择运行模式:
echo.
echo   1) 简化版API服务器 (推荐，可在任何平台运行)
echo   2) 完整版API服务器 (需要pidgenx.dll)
echo   3) 命令行工具
echo   4) 测试程序
echo   5) 退出
echo.
set /p choice="请输入选项 (1-5): "

if "%choice%"=="1" goto simple
if "%choice%"=="2" goto full
if "%choice%"=="3" goto cli
if "%choice%"=="4" goto test
if "%choice%"=="5" goto end
echo 无效选项
goto end

:simple
echo.
echo 启动简化版API服务器...
echo 访问 http://localhost:5000 查看API文档
echo 按 Ctrl+C 停止服务器
echo.
python simple_app.py
goto end

:full
echo.
echo 启动完整版API服务器...
echo 访问 http://localhost:5000 查看API文档
echo 按 Ctrl+C 停止服务器
echo.
python app.py
goto end

:cli
echo.
set /p key="请输入要检测的密钥或EPID: "
python cli.py "%key%"
pause
goto end

:test
echo.
python test.py
pause
goto end

:end
