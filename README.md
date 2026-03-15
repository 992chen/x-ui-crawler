# X-UI 面板节点爬取与测试工具

一个用于自动搜索、爬取和测试 x-ui 面板代理节点的 Python 工具。

## 功能特性

- 🔍 **自动搜索**：通过 360 Quake API 搜索暴露的 x-ui 面板
- 🔐 **自动登录**：尝试使用默认账号密码 (admin/admin) 登录面板
- 📥 **节点爬取**：爬取面板中的代理节点信息
- ⚡ **可用性测试**：测试节点可用性和延迟
- 🔄 **智能去重**：按 IP 和协议去重，保留延迟最低的节点
- 🌍 **IP 归属地**：根据节点 IP 归属地重命名节点备注
- 📁 **分类保存**：将节点按协议分类保存到不同文件

## 支持的协议

| 协议 | 输出文件 |
|------|----------|
| VMess | v2.txt |
| VLess | v2.txt |
| Trojan | trojan.txt |
| Shadowsocks | ss.txt |
| SOCKS5 | socks5.txt |
| HTTP | http.txt |

## 环境要求

- Python 3.8+
- xray 或 v2ray（用于测试 vmess/vless/trojan 节点）

## 安装指南

### 1. 安装 Python

#### Windows

1. 访问 [Python 官网](https://www.python.org/downloads/) 下载 Python 3.8+ 版本
2. 运行安装程序，**勾选 "Add Python to PATH"**
3. 验证安装：
```bash
python --version
pip --version
```

#### Linux (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install python3 python3-pip -y
python3 --version
```

#### macOS

```bash
# 使用 Homebrew
brew install python3
python3 --version
```

### 2. 安装 Python 依赖

```bash
# 方式一：使用 requirements.txt（推荐）
pip install -r requirements.txt

# 方式二：手动安装
pip install requests urllib3 PySocks
```

### 3. 安装 xray（可选，用于测试节点）

xray 用于测试 VMess、VLess、Trojan 协议节点的可用性。

#### Windows

1. 访问 [Xray-core Releases](https://github.com/XTLS/Xray-core/releases) 下载最新版本
2. 解压到任意目录（如 `C:\Tools\xray`）
3. 将 xray.exe 所在目录添加到系统环境变量 PATH，或放置到以下位置之一：
   - `C:\Program Files\xray\xray.exe`
   - `C:\Program Files\v2ray\v2ray.exe`
   - `%USERPROFILE%\Tools\xray\xray.exe`
   - `%USERPROFILE%\Tools\v2ray\v2ray.exe`

#### Linux

```bash
# 下载安装脚本
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install

# 验证安装
xray version
```

#### macOS

```bash
# 使用 Homebrew
brew install xray

# 验证安装
xray version
```

### 4. 获取 Quake API 密钥

1. 访问 [360 Quake](https://quake.360.net/)
2. 注册并登录账号
3. 进入个人中心获取 API Key

### 5. 验证环境

```bash
# 检查 Python
python --version

# 检查依赖
pip list | grep -E "requests|urllib3|PySocks"

# 检查 xray（可选）
xray version
```

## 配置方式

### 方式一：配置文件（推荐）

编辑 `config.json` 文件：

```json
{
    "quake_api_key": "YOUR_API_KEY",
    "target_copy_path": "C:\\phpstudy_pro\\WWW\\x-ui",
    "max_workers": 20,
    "ip_query_workers": 10,
    "node_test_timeout": 5,
    "max_search_results": 10000,
    "output_dir": "."
}
```

### 方式二：环境变量

```bash
# Windows PowerShell
$env:QUAKE_API_KEY = "YOUR_API_KEY"
$env:XUI_OUTPUT_PATH = "C:\path\to\output.txt"

# Linux/macOS
export QUAKE_API_KEY="YOUR_API_KEY"
export XUI_OUTPUT_PATH="/path/to/output.txt"
```

### 方式三：命令行参数

```bash
python x-ui.py --api-key YOUR_API_KEY --output C:\path\to\output.txt
```

## 使用方法

### 基本使用

```bash
# 使用默认配置运行
python x-ui.py

# 查看帮助信息
python x-ui.py --help

# 生成默认配置文件
python x-ui.py --init-config
```

### 命令行参数

| 参数 | 简写 | 说明 |
|------|------|------|
| `--api-key` | `-k` | Quake API 密钥 |
| `--output` | `-o` | v2.txt 输出目标文件路径 |
| `--max-results` | `-m` | 最大搜索结果数 |
| `--max-workers` | `-w` | 最大并发线程数 |
| `--config` | `-c` | 配置文件路径 |
| `--init-config` | - | 生成默认配置文件 |
| `--debug` | `-d` | 启用调试模式 |

### 使用示例

```bash
# 指定 API 密钥运行
python x-ui.py --api-key YOUR_API_KEY

# 指定输出路径
python x-ui.py --output C:\phpstudy_pro\WWW\x-ui

# 限制搜索结果数量（快速测试）
python x-ui.py --max-results 1000

# 启用调试模式
python x-ui.py --debug

# 组合使用
python x-ui.py -k YOUR_API_KEY -o C:\output\x-ui -m 5000 -w 30
```

## 配置优先级

配置加载优先级从高到低：

1. **命令行参数**
2. **配置文件** (config.json)
3. **环境变量**
4. **默认值**

## 输出文件说明

运行完成后会生成以下文件：

| 文件 | 说明 |
|------|------|
| `data` | 原始爬取的节点数据 |
| `test_results.json` | 所有节点的测试结果 |
| `available_nodes.txt` | 可用节点的可读报告 |
| `renamed_nodes.json` | 重命名后的节点数据 |
| `v2.txt` | VMess 和 VLess 协议节点 |
| `http.txt` | HTTP 代理节点 |
| `socks5.txt` | SOCKS5 代理节点 |
| `trojan.txt` | Trojan 协议节点 |
| `ss.txt` | Shadowsocks 协议节点 |

## 获取 Quake API 密钥

1. 访问 [360 Quake](https://quake.360.net/)
2. 注册并登录账号
3. 进入个人中心获取 API Key

## 配置参数说明

| 参数 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `quake_api_key` | string | "" | 360 Quake API 密钥 |
| `target_copy_path` | string | C:\phpstudy_pro\WWW\x-ui | v2.txt 输出目标文件路径 |
| `max_workers` | int | 20 | 最大并发线程数 |
| `ip_query_workers` | int | 10 | IP 地理位置查询并发数 |
| `node_test_timeout` | int | 5 | 节点测试超时时间（秒） |
| `max_search_results` | int | 10000 | Quake API 最大搜索结果数 |
| `output_dir` | string | "." | 输出目录 |

## 注意事项

1. **API 密钥安全**：请勿将 API 密钥上传到公开仓库
2. **网络环境**：部分节点可能需要特定网络环境才能访问
3. **法律合规**：请确保使用本工具符合当地法律法规
4. **资源占用**：高并发测试会占用较多系统资源

## 常见问题

### Q: 为什么有些节点测试失败？

A: 可能原因：
- 节点服务器已关闭
- 网络连接超时
- 需要特定的网络环境

### Q: 如何提高测试速度？

A: 可以增加 `max_workers` 参数值，但注意系统资源限制。

### Q: 为什么需要 xray/v2ray？

A: 用于测试 VMess、VLess、Trojan 协议节点的可用性。

## 许可证

本项目仅供学习交流使用，请勿用于非法用途。

## 免责声明

本工具仅供技术研究和学习使用，使用者需自行承担使用本工具产生的一切后果。作者不对任何因使用本工具而导致的直接或间接损失负责。
