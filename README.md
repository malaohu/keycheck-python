# KeyCheck Python

微软产品密钥检测工具的Python版本，支持查询Windows/Office剩余激活次数。

## 功能特性

- ✅ 验证Windows/Office产品密钥格式
- ✅ 查询密钥的剩余激活次数
- ✅ 支持单个/批量密钥检测
- ✅ RESTful API接口
- ✅ 命令行工具
- ✅ 支持所有Windows/Office版本的证书配置

## 项目结构

```
keycheck-python/
├── app.py                  # Flask API服务器
├── cli.py                  # 命令行工具
├── keycheck/
│   ├── __init__.py
│   ├── activation.py       # 激活次数查询模块
│   ├── checker.py          # 密钥检查主模块
│   ├── config_parser.py    # 配置文件解析
│   ├── models.py           # 数据模型
│   └── pidgenx.py          # PidGenX DLL调用封装
├── config/
│   └── PkeyData.xml        # 证书配置文件
├── pkeyconfig/             # 证书文件目录
├── requirements.txt
└── README.md
```

## 安装

```bash
# 克隆项目
git clone <repository>
cd keycheck-python

# 安装依赖
pip install -r requirements.txt
```

## 使用方法

### 1. 命令行工具

```bash
# 检测单个密钥
python cli.py XXXXX-XXXXX-XXXXX-XXXXX-XXXXX

# 显示详细信息
python cli.py -v XXXXX-XXXXX-XXXXX-XXXXX-XXXXX

# 指定Office证书检测
python cli.py --cindex 900 XXXXX-XXXXX-XXXXX-XXXXX-XXXXX

# 指定Windows证书检测
python cli.py --cindex 901 XXXXX-XXXXX-XXXXX-XXXXX-XXXXX

# 直接通过EPID查询激活次数
python cli.py --epid "03612-03390-000-000000-03-2052-19041.0000-0592024"
```

### 2. API服务器

```bash
# 启动服务器
python app.py

# 指定端口
python app.py --port 8080

# 调试模式
python app.py --debug
```

## API接口

### 健康检查

```
GET /api/health
```

响应:
```json
{
    "status": "ok",
    "pidgenx_available": true,
    "configs_count": 29
}
```

### 获取配置列表

```
GET /api/configs
```

响应:
```json
{
    "configs": [
        {
            "id": 1,
            "name": "Windows 10 / WinSvr 16 - 19 / Build 19043",
            "path": "Windows 10\\pkeyconfig.xrm-ms"
        }
    ]
}
```

### 检测密钥

```
POST /api/check
Content-Type: application/json

{
    "k": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
    "cindex": 0,
    "check_count": true
}
```

参数说明:
- `k`: 密钥字符串 (必填)
- `cindex`: 证书索引 (可选, 默认0)
  - `0`: 遍历所有证书
  - `900`: 仅Office证书
  - `901`: 仅Windows证书
  - 其他: 指定证书ID
- `check_count`: 是否查询激活次数 (可选, 默认true)

响应:
```json
{
    "success": true,
    "mode": "single",
    "result": {
        "product_key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
        "key_config": "Windows 10 / WinSvr 16 - 19 / Build 19043",
        "product_name": "Windows 10 Pro",
        "edition_id": "Professional",
        "ep_id": "03612-03390-000-000000-03-2052-19041.0000-0592024",
        "product_id": "00331-10000-00001-AA123",
        "key_sku": "{abc123-def456}",
        "license_type": "Retail",
        "license_channel": "Retail",
        "part_num": "XXXXX",
        "active_count": "5",
        "is_error": false,
        "error_message": ""
    }
}
```

### 简单检测

```
POST /api/check/simple
Content-Type: application/json

{
    "k": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
}
```

响应:
```json
{
    "success": true,
    "results": [
        {
            "key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
            "product": "Windows 10 Pro",
            "count": "5",
            "license_type": "Retail"
        }
    ]
}
```

### 批量检测

```
POST /api/check/batch
Content-Type: application/json

{
    "keys": [
        "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
        "YYYYY-YYYYY-YYYYY-YYYYY-YYYYY"
    ],
    "cindex": 0
}
```

## 使用示例

### Python调用示例

```python
import requests

# 检测单个密钥
response = requests.post('http://localhost:5000/api/check', json={
    'k': 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX',
    'cindex': 0,
    'check_count': True
})

result = response.json()
if result['success']:
    print(f"产品: {result['result']['product_name']}")
    print(f"激活次数: {result['result']['active_count']}")
```

### cURL示例

```bash
# 检测密钥
curl -X POST http://localhost:5000/api/check \
  -H "Content-Type: application/json" \
  -d '{"k": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"}'

# 简单检测
curl -X POST http://localhost:5000/api/check/simple \
  -H "Content-Type: application/json" \
  -d '{"k": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"}'
```

## 支持的产品

### Windows
- Windows 11 (各版本)
- Windows 10 (各版本, 包括LTSC)
- Windows 8/8.1
- Windows 7
- Windows Vista
- Windows Server 2008-2022

### Office
- Office 365 / 2019+
- Office 2016
- Office 2013
- Office 2010

### Visual Studio
- VS 2010-2022

## 注意事项

1. **PidGenX DLL**: 核心密钥验证功能依赖Windows平台的`pidgenx.dll`，在Linux/macOS上只能查询激活次数，无法验证密钥有效性。

2. **网络要求**: 查询激活次数需要访问Microsoft激活服务器，需要网络连接。

3. **使用限制**: 请仅用于合法用途，如验证自己购买的产品密钥。

## 许可证

本项目仅供学习研究使用。
