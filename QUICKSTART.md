# KeyCheck Python 快速使用指南

## 快速开始

### 1. 安装依赖

```bash
pip install flask flask-cors requests
```

### 2. 启动API服务器

```bash
# 简化版 (推荐，可在任何平台运行)
python simple_app.py

# 或使用启动脚本
./start.sh    # Linux/Mac
start.bat     # Windows
```

### 3. 查询激活次数

#### 通过EPID查询

```bash
curl -X POST http://localhost:5000/api/query \
  -H "Content-Type: application/json" \
  -d '{"epid": "03612-03390-000-000000-03-2052-19041.0000-0592024"}'
```

#### 命令行查询

```bash
python cli.py --epid "03612-03390-000-000000-03-2052-19041.0000-0592024"
```

## API接口说明

### 简化版 (simple_app.py)

| 接口 | 方法 | 说明 |
|------|------|------|
| `/api/health` | GET | 健康检查 |
| `/api/query` | POST | 查询EPID激活次数 |
| `/api/query/batch` | POST | 批量查询EPID激活次数 |

### 完整版 (app.py)

| 接口 | 方法 | 说明 |
|------|------|------|
| `/api/health` | GET | 健康检查 |
| `/api/configs` | GET | 获取所有证书配置 |
| `/api/check` | POST | 检测密钥 |
| `/api/check/simple` | POST | 简单检测 |
| `/api/check/batch` | POST | 批量检测 |

## EPID格式说明

EPID (Extended Product ID) 格式示例：
```
03612-03390-000-000000-03-2052-19041.0000-0592024
```

常见EPID前缀：
- `03612` - Windows 10/11 (Build 10000+)
- `06401` - Windows 8.1 (Build 9600+)
- `05426` - Windows 8 (Build 9200+)
- `55041` - Windows 7及更早版本

## 使用场景

### 场景1: 查询Windows密钥剩余激活次数

1. 首先需要获取密钥的EPID
2. 使用EPID查询激活次数

### 场景2: 查询Office密钥剩余激活次数

同样需要先获取EPID，然后查询。

### 场景3: 批量查询

使用批量接口一次查询多个EPID：
```bash
curl -X POST http://localhost:5000/api/query/batch \
  -H "Content-Type: application/json" \
  -d '{"epids": ["epid1", "epid2", "epid3"]}'
```

## 注意事项

1. **网络要求**: 查询激活次数需要访问Microsoft激活服务器
2. **使用限制**: 请仅用于验证自己购买的产品密钥
3. **平台限制**: 
   - 简化版可在任何平台运行
   - 完整版的密钥验证功能仅支持Windows

## 常见问题

**Q: 如何获取密钥的EPID?**

A: 在Windows上可以使用以下命令获取：
```cmd
slmgr.vbs /dlv
```

**Q: 查询返回错误代码怎么办?**

A: 常见错误代码：
- `0x67` - 密钥已被阻止
- `0x86` - 无法查询

**Q: 在Linux/Mac上能用吗?**

A: 简化版可以，完整版的密钥验证功能需要Windows。
