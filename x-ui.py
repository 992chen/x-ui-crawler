"""
X-UI 面板节点爬取与测试工具

功能说明：
1. 通过 360 Quake API 搜索暴露的 x-ui 面板
2. 尝试用默认账号密码 (admin/admin) 登录面板
3. 爬取面板中的代理节点信息
4. 测试节点可用性和延迟
5. 按 IP 和协议去重，保留延迟最低的节点
6. 根据节点 IP 归属地重命名节点备注
7. 将节点按协议分类保存到不同文件

输出文件：
- data: 原始爬取的节点数据
- test_results.json: 所有节点的测试结果
- available_nodes.txt: 可用节点的可读报告
- renamed_nodes.json: 重命名后的节点数据
- v2.txt: vmess 和 vless 协议节点
- http.txt: http 代理节点
- socks5.txt: socks5 代理节点
- trojan.txt: trojan 协议节点
- ss.txt: shadowsocks 协议节点
"""

import json
import base64
import socket
import os
import time
import subprocess
import tempfile
import random
import struct
import hashlib
import logging
import threading
import argparse
from contextlib import contextmanager
from urllib.parse import urlparse, quote, parse_qs
from dataclasses import dataclass
from typing import Optional, Dict, List, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3
import socks

# 禁用 SSL 警告：由于目标 x-ui 面板可能使用自签名证书，需要禁用验证
# 生产环境中应考虑使用有效的 CA 证书
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 配置日志记录
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


class Config:
    """全局配置类 - 集中管理所有可配置参数
    
    配置优先级：
    1. 命令行参数
    2. 配置文件 (config.json)
    3. 环境变量
    4. 默认值
    """
    
    # API 配置
    QUAKE_API_KEY: str = os.environ.get('QUAKE_API_KEY', '')
    
    # 超时配置 (秒)
    DEFAULT_TIMEOUT: int = 10
    API_REQUEST_TIMEOUT: int = 30
    IP_QUERY_TIMEOUT: int = 5
    NODE_TEST_TIMEOUT: int = 5
    
    # 延迟配置 (秒)
    API_REQUEST_DELAY: float = 0.5
    V2RAY_STARTUP_DELAY: float = 3.0
    
    # 并发配置
    MAX_WORKERS: int = 20
    IP_QUERY_WORKERS: int = 10
    
    # 输出配置
    OUTPUT_DIR: str = '.'
    TARGET_COPY_PATH: str = os.environ.get('XUI_OUTPUT_PATH', r'C:\phpstudy_pro\WWW\x-ui')
    
    # 搜索配置
    MAX_SEARCH_RESULTS: int = 10000
    
    @classmethod
    def load_from_file(cls, config_path: str = 'config.json') -> bool:
        """从配置文件加载配置
        
        Args:
            config_path: 配置文件路径
            
        Returns:
            加载成功返回 True
        """
        if not os.path.exists(config_path):
            return False
        
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = json.load(f)
            
            # 更新配置项（仅更新存在的键）
            if 'quake_api_key' in config:
                cls.QUAKE_API_KEY = config['quake_api_key']
            if 'target_copy_path' in config:
                cls.TARGET_COPY_PATH = config['target_copy_path']
            if 'max_workers' in config:
                cls.MAX_WORKERS = config['max_workers']
            if 'ip_query_workers' in config:
                cls.IP_QUERY_WORKERS = config['ip_query_workers']
            if 'node_test_timeout' in config:
                cls.NODE_TEST_TIMEOUT = config['node_test_timeout']
            if 'max_search_results' in config:
                cls.MAX_SEARCH_RESULTS = config['max_search_results']
            if 'output_dir' in config:
                cls.OUTPUT_DIR = config['output_dir']
            
            logger.info(f"已从配置文件加载配置: {config_path}")
            return True
        except (json.JSONDecodeError, IOError) as e:
            logger.warning(f"加载配置文件失败: {str(e)}")
            return False
    
    @classmethod
    def create_default_config(cls, config_path: str = 'config.json') -> None:
        """创建默认配置文件
        
        Args:
            config_path: 配置文件路径
        """
        default_config = {
            "quake_api_key": "",
            "target_copy_path": r"C:\phpstudy_pro\WWW\x-ui",
            "max_workers": 20,
            "ip_query_workers": 10,
            "node_test_timeout": 5,
            "max_search_results": 10000,
            "output_dir": "."
        }
        
        try:
            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(default_config, f, indent=4, ensure_ascii=False)
            logger.info(f"已创建默认配置文件: {config_path}")
        except IOError as e:
            logger.warning(f"创建配置文件失败: {str(e)}")

PROTOCOL_FILE_MAP = {
    'vmess': 'v2.txt',
    'vless': 'v2.txt',
    'http': 'http.txt',
    'socks5': 'socks5.txt',
    'socks': 'socks5.txt',
    'trojan': 'trojan.txt',
    'shadowsocks': 'ss.txt',
}

DEFAULT_HEADERS = {
    'Accept': 'application/json, text/plain, */*',
    'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6,pt;q=0.5',
    'Connection': 'keep-alive',
    'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36 Edg/132.0.0.0',
    'X-Requested-With': 'XMLHttpRequest'
}

VMESS_ADDRESS_FIELDS = ['add', 'address', 'addr', 'host']


@dataclass
class NodeInfo:
    """节点信息数据类
    
    Attributes:
        protocol: 协议类型 (vmess, vless, trojan, shadowsocks, socks5, http)
        remark: 节点备注/名称
        port: 端口号
        link: 完整的代理链接
        source: 节点来源 (x-ui 面板地址)
    """
    protocol: str
    remark: str
    port: str
    link: str
    source: str = ""


@dataclass
class NodeTestResult:
    """节点测试结果数据类
    
    Attributes:
        protocol: 协议类型
        remark: 节点备注
        link: 代理链接
        host: 主机地址
        port: 端口号
        ping: 延迟 (毫秒)
        available: 是否可用
        source: 节点来源
    """
    protocol: str
    remark: str
    link: str
    host: Optional[str] = None
    port: Optional[int] = None
    ping: Optional[int] = None
    available: bool = False
    source: str = ""


class Base64Decoder:
    """Base64 URL 解码工具类
    
    用于解码 vmess 链接等 Base64 编码的内容
    """
    
    @staticmethod
    def add_padding(encoded: str) -> str:
        """为 Base64 字符串添加填充字符
        
        Base64 编码的字符串长度必须是 4 的倍数，
        此方法自动添加 '=' 填充字符
        
        Args:
            encoded: 原始 Base64 字符串
            
        Returns:
            添加填充后的 Base64 字符串
        """
        padding = 4 - (len(encoded) % 4)
        return encoded if padding == 4 else encoded + '=' * padding
    
    @staticmethod
    def decode(encoded: str) -> Optional[str]:
        """解码 Base64 URL 安全编码的字符串
        
        Args:
            encoded: Base64 编码的字符串
            
        Returns:
            解码后的字符串，解码失败返回 None
        """
        try:
            padded = Base64Decoder.add_padding(encoded)
            return base64.urlsafe_b64decode(padded).decode('utf-8')
        except (ValueError, UnicodeDecodeError, base64.binascii.Error):
            return None


class LinkParser:
    """代理链接解析器
    
    用于解析各种代理协议的链接，提取主机、端口等信息
    支持的协议: vmess, vless, trojan, shadowsocks, socks5, http
    """
    
    @staticmethod
    def detect_protocol(link: str) -> Optional[str]:
        """从链接中检测协议类型
        
        Args:
            link: 代理链接
            
        Returns:
            协议名称，无法识别返回 None
        """
        if '://' not in link:
            return None
        protocol = link.split('://')[0].lower()
        if protocol == 'ss':
            return 'shadowsocks'
        return protocol
    
    @staticmethod
    def parse(link: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """解析代理链接，提取主机、端口和协议
        
        Args:
            link: 代理链接
            
        Returns:
            元组 (主机, 端口, 协议)，解析失败返回 (None, None, None)
        """
        protocol, encoded = LinkParser._split_protocol(link)
        if not protocol:
            return None, None, None
        
        protocol = protocol.lower()
        
        if protocol == 'vmess':
            return LinkParser._parse_vmess(encoded)
        elif protocol == 'ss':
            return LinkParser._parse_shadowsocks(encoded)
        elif protocol in ['vless', 'trojan']:
            return LinkParser._parse_standard_url(link)
        elif protocol in ['socks5', 'http']:
            return LinkParser._parse_standard_url(link)
        
        return None, None, None
    
    @staticmethod
    def _split_protocol(link: str) -> Tuple[Optional[str], Optional[str]]:
        """分离链接中的协议和内容部分
        
        Args:
            link: 代理链接
            
        Returns:
            元组 (协议, 编码内容)
        """
        if '://' not in link:
            return None, None
        protocol, encoded = link.split('://', 1)
        encoded = encoded.split('#')[0]
        return protocol, encoded
    
    @staticmethod
    def _parse_vmess(encoded: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """解析 vmess 协议链接
        
        vmess 链接格式: vmess://base64编码的json配置
        
        Args:
            encoded: Base64 编码的 vmess 配置
            
        Returns:
            元组 (主机, 端口, 协议名)
        """
        decoded = Base64Decoder.decode(encoded)
        if not decoded:
            return None, None, None
        
        try:
            config = json.loads(decoded)
            for addr_field in VMESS_ADDRESS_FIELDS:
                if addr_field in config and 'port' in config:
                    return config[addr_field], int(config['port']), 'vmess'
        except json.JSONDecodeError:
            pass
        
        return None, None, None
    
    @staticmethod
    def _parse_shadowsocks(encoded: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """解析 shadowsocks 协议链接
        
        支持两种格式:
        1. method:password@host:port
        2. base64(method:password@host:port)
        
        Args:
            encoded: ss 链接的内容部分
            
        Returns:
            元组 (主机, 端口, 协议名)
        """
        if '@' in encoded:
            try:
                _, host_port = encoded.split('@', 1)
                host, port = host_port.split(':', 1)
                return host, int(port), 'shadowsocks'
            except (ValueError, IndexError):
                pass
        
        decoded = Base64Decoder.decode(encoded)
        if decoded and '@' in decoded:
            try:
                _, host_port = decoded.split('@', 1)
                host, port = host_port.split(':', 1)
                return host, int(port), 'shadowsocks'
            except (ValueError, IndexError):
                pass
        
        return None, None, None
    
    @staticmethod
    def _parse_standard_url(link: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
        """解析标准 URL 格式的代理链接
        
        适用于 vless, trojan, socks5, http 等协议
        格式: protocol://userinfo@host:port?params#remark
        
        Args:
            link: 代理链接
            
        Returns:
            元组 (主机, 端口, 协议名)
        """
        try:
            url = urlparse(link)
            if url.hostname and url.port:
                return url.hostname, url.port, url.scheme
        except (ValueError, AttributeError):
            pass
        return None, None, None


class XUI:
    """X-UI 面板 API 客户端
    
    用于与 x-ui 面板进行交互，包括登录、获取节点列表、生成代理链接等
    """
    
    def __init__(self, base_url: str):
        """初始化 XUI 客户端
        
        Args:
            base_url: x-ui 面板地址 (如 http://192.168.1.1:54321)
        """
        self.base_url = base_url.rstrip('/')
        self.session: Optional[str] = None
    
    def login(self, username: str = 'admin', password: str = 'admin') -> bool:
        """登录 x-ui 面板
        
        使用默认的 admin/admin 凭据尝试登录
        
        Args:
            username: 用户名，默认 admin
            password: 密码，默认 admin
            
        Returns:
            登录成功返回 True，失败返回 False
        """
        url = f'{self.base_url}/login'
        headers = {
            **DEFAULT_HEADERS,
            'Origin': self.base_url,
            'Referer': f'{self.base_url}/',
        }
        
        try:
            response = requests.post(
                url, 
                headers=headers, 
                data={'username': username, 'password': password}, 
                verify=False,
                timeout=Config.DEFAULT_TIMEOUT
            )
            
            if response.status_code == 200 and 'Set-Cookie' in response.headers:
                self.session = response.headers['Set-Cookie'].split(';')[0].split('=')[1]
                return True
        except requests.RequestException:
            pass
        
        return False
    
    def get_inbound_list(self) -> Optional[Dict[str, Any]]:
        """获取面板中的入站列表（代理节点列表）
        
        需要先调用 login() 方法登录
        
        Returns:
            包含节点列表的字典，失败返回 None
            
        Raises:
            ValueError: 未登录时调用
        """
        if not self.session:
            raise ValueError("请先登录")
        
        url = f'{self.base_url}/xui/inbound/list'
        headers = {
            **DEFAULT_HEADERS,
            'Cookie': f'session={self.session}',
            'Origin': self.base_url,
            'Referer': f'{self.base_url}/xui/inbounds',
        }
        
        try:
            response = requests.post(url, headers=headers, verify=False, timeout=Config.DEFAULT_TIMEOUT)
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return None
    
    def generate_links(self, data: Dict[str, Any]) -> List[NodeInfo]:
        """从面板数据生成代理链接列表
        
        Args:
            data: get_inbound_list() 返回的数据
            
        Returns:
            NodeInfo 对象列表
        """
        results = []
        host = urlparse(self.base_url).hostname
        source = self.base_url
        
        for inbound in data.get('obj', []):
            if not inbound.get('enable', True):
                continue
            
            protocol = inbound['protocol'].lower()
            if protocol not in PROTOCOL_FILE_MAP:
                continue
            
            port = str(inbound['port'])
            remark = str(inbound['remark'])
            
            try:
                settings = json.loads(inbound['settings'])
                stream_settings = json.loads(inbound['streamSettings'])
            except (json.JSONDecodeError, KeyError):
                continue
            
            link = self._generate_link(protocol, host, port, remark, settings, stream_settings)
            if link:
                results.append(NodeInfo(protocol=protocol, remark=remark, port=port, link=link, source=source))
        
        return results
    
    def _generate_link(
        self, 
        protocol: str, 
        host: str, 
        port: str, 
        remark: str,
        settings: Dict[str, Any],
        stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """根据协议类型生成对应的代理链接
        
        Args:
            protocol: 协议类型
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置 (包含用户ID、密码等)
            stream_settings: 传输设置 (包含网络类型、TLS配置等)
            
        Returns:
            代理链接字符串，生成失败返回 None
        """
        generators = {
            'vless': self._generate_vless_link,
            'vmess': self._generate_vmess_link,
            'trojan': self._generate_trojan_link,
            'shadowsocks': self._generate_ss_link,
            'socks': self._generate_socks_link,
            'socks5': self._generate_socks_link,
            'http': self._generate_http_link,
        }
        
        generator = generators.get(protocol)
        if generator:
            return generator(host, port, remark, settings, stream_settings)
        return None
    
    def _generate_vless_link(
        self, host: str, port: str, remark: str, 
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 vless 协议链接
        
        vless 链接格式: vless://uuid@host:port?type=tcp&security=tls#remark
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            vless 链接字符串
        """
        try:
            v2id = settings['clients'][0]['id']
            network = stream_settings.get('network', 'tcp')
            security = stream_settings.get('security', '')
            flow = settings['clients'][0].get('flow', '')
            
            server_name = None
            params = []
            
            if security == 'tls':
                tls_settings = stream_settings.get('tlsSettings', {})
                server_name = tls_settings.get('serverName', '')
                if tls_settings.get('fingerprint'):
                    params.append(f"fp={tls_settings['fingerprint']}")
            elif security == 'reality':
                reality_settings = stream_settings.get('realitySettings', {})
                server_name = reality_settings.get('serverName', '')
                if not server_name:
                    server_names = reality_settings.get('serverNames', [])
                    if server_names and len(server_names) > 0:
                        server_name = server_names[0]
                if not server_name and reality_settings.get('dest'):
                    dest = reality_settings.get('dest')
                    server_name = dest.split(':')[0] if ':' in dest else dest
                sni = server_name if server_name else host
                params.append(f"sni={sni}")
                if reality_settings.get('fingerprint'):
                    params.append(f"fp={reality_settings['fingerprint']}")
                else:
                    params.append("fp=chrome")
                if reality_settings.get('publicKey'):
                    params.append(f"pbk={reality_settings['publicKey']}")
                if reality_settings.get('shortId'):
                    params.append(f"sid={reality_settings['shortId']}")
                if reality_settings.get('spiderX'):
                    params.append(f"spx={reality_settings['spiderX']}")
            
            address = host
            
            base_params = f"type={network}&security={security}"
            if flow and security in ['tls', 'reality']:
                base_params += f"&flow={flow}"
            if params:
                base_params += "&" + "&".join(params)
            
            encoded_remark = quote(remark, safe='')
            return f"vless://{v2id}@{address}:{port}?{base_params}#{encoded_remark}"
        except (KeyError, IndexError):
            return None
    
    def _generate_vmess_link(
        self, host: str, port: str, remark: str,
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 vmess 协议链接
        
        vmess 链接格式: vmess://base64编码的json配置
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            vmess 链接字符串
        """
        try:
            v2id = settings['clients'][0]['id']
            network = stream_settings.get('network', 'tcp')
            security = stream_settings.get('security', '')
            typee = stream_settings.get('tcpSettings', {}).get('header', {}).get('type', 'none')
            host_ = stream_settings.get('wsSettings', {}).get('headers', {}).get('Host', '')
            path = stream_settings.get('wsSettings', {}).get('path', '')
            
            server_name = None
            if security == 'tls':
                server_name = stream_settings.get('tlsSettings', {}).get('serverName', '')
            elif security == 'reality':
                server_name = stream_settings.get('realitySettings', {}).get('serverName', '')
            
            address = server_name if server_name else host
            
            vmess_config = {
                "v": "2", "ps": remark, "add": address, "port": port,
                "id": v2id, "aid": "0", "net": network, "type": typee,
                "host": host_, "path": path, "tls": security
            }
            vmess_str = json.dumps(vmess_config, separators=(',', ':'))
            return "vmess://" + base64.urlsafe_b64encode(vmess_str.encode()).decode()
        except (KeyError, IndexError):
            return None
    
    def _generate_trojan_link(
        self, host: str, port: str, remark: str,
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 trojan 协议链接
        
        trojan 链接格式: trojan://password@host:port#remark
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            trojan 链接字符串
        """
        try:
            password = settings['clients'][0]['password']
            security = stream_settings.get('security', '')
            
            server_name = None
            if security == 'tls':
                server_name = stream_settings.get('tlsSettings', {}).get('serverName', '')
            
            address = server_name if server_name else host
            
            return f"trojan://{password}@{address}:{port}#{remark}"
        except (KeyError, IndexError):
            return None
    
    def _generate_ss_link(
        self, host: str, port: str, remark: str,
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 shadowsocks 协议链接
        
        ss 链接格式: ss://base64(method:password@host:port)#remark
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            ss 链接字符串
        """
        method = settings.get('method', '')
        password = settings.get('password', '')
        if method and password:
            userinfo = f"{method}:{password}@{host}:{port}"
            return "ss://" + base64.urlsafe_b64encode(userinfo.encode()).decode() + f"#{remark}"
        return None
    
    def _generate_socks_link(
        self, host: str, port: str, remark: str,
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 socks5 协议链接
        
        socks5 链接格式: socks5://user:pass@host:port
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            socks5 链接字符串
        """
        accounts = settings.get('accounts', [])
        if accounts:
            account = accounts[0]
            return f"socks5://{account['user']}:{account['pass']}@{host}:{port}"
        return None
    
    def _generate_http_link(
        self, host: str, port: str, remark: str,
        settings: Dict[str, Any], stream_settings: Dict[str, Any]
    ) -> Optional[str]:
        """生成 http 代理链接
        
        http 代理链接格式: http://user:pass@host:port
        
        Args:
            host: 服务器地址
            port: 端口号
            remark: 节点备注
            settings: 节点设置
            stream_settings: 传输设置
            
        Returns:
            http 代理链接字符串
        """
        accounts = settings.get('accounts', [])
        if accounts:
            account = accounts[0]
            return f"http://{account['user']}:{account['pass']}@{host}:{port}"
        return None


class QuakeAPI:
    """360 Quake API 客户端
    
    用于通过 360 Quake 网络空间测绘平台搜索暴露的 x-ui 面板
    """
    
    BASE_URL = "https://quake.360.net/api/v3"
    
    def __init__(self, api_key: str):
        """初始化 Quake API 客户端
        
        Args:
            api_key: 360 Quake API 密钥
        """
        self.api_key = api_key
        self.headers = {
            'X-QuakeToken': api_key,
            'Content-Type': 'application/json'
        }
    
    def search_xui_panels(self, max_results: int = 10000) -> List[str]:
        """搜索 x-ui 面板地址
        
        使用分页方式获取最多 max_results 个结果
        每次请求 100 条，请求间隔 0.5 秒避免频率限制
        
        Args:
            max_results: 最大返回结果数，默认 10000
            
        Returns:
            x-ui 面板地址列表 (格式: ip:port)
        """
        query = 'rule:"x-ui"'
        url = f"{self.BASE_URL}/search/quake_service"
        
        all_results: List[str] = []
        page_size = 100
        start = 0
        
        while len(all_results) < max_results:
            payload = {
                'query': query,
                'start': start,
                'size': page_size
            }
            
            try:
                response = requests.post(url, headers=self.headers, json=payload, timeout=Config.API_REQUEST_TIMEOUT)
                if response.status_code == 200:
                    data = response.json()
                    results = self._parse_results(data)
                    
                    if not results:
                        break
                    
                    all_results.extend(results)
                    logger.info(f"已获取 {len(all_results)} 条数据...")
                    
                    if len(results) < page_size:
                        break
                    
                    start += page_size
                    time.sleep(Config.API_REQUEST_DELAY)
                else:
                    logger.error(f"Quake API 请求失败: {response.status_code} - {response.text}")
                    break
            except requests.RequestException as e:
                logger.error(f"Quake API 请求异常: {str(e)}")
                break
        
        return all_results[:max_results]
    
    def _parse_results(self, data: Dict[str, Any]) -> List[str]:
        """解析 Quake API 返回的数据
        
        Args:
            data: API 返回的 JSON 数据
            
        Returns:
            ip:port 格式的地址列表
        """
        results = []
        for item in data.get('data', []):
            ip = item.get('ip', '')
            port = item.get('port', '')
            if ip and port:
                results.append(f"{ip}:{port}")
        return results


class IPLocationFinder:
    """IP 归属地查询器
    
    使用单例模式和缓存机制，避免重复查询同一 IP
    支持多个 IP 地理位置 API，自动切换备用 API
    线程安全实现
    """
    
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        """线程安全的单例模式：确保全局只有一个实例"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    instance = super().__new__(cls)
                    instance._cache: Dict[str, str] = {}
                    instance._cache_lock = threading.Lock()
                    cls._instance = instance
        return cls._instance
    
    def get_location(self, ip: str) -> str:
        """获取 IP 的地理位置
        
        优先使用缓存，缓存未命中时查询 API
        线程安全实现
        
        Args:
            ip: IP 地址
            
        Returns:
            地理位置字符串 (如 "中国-北京")
        """
        with self._cache_lock:
            if ip in self._cache:
                return self._cache[ip]
        
        location = self._query_location(ip)
        
        with self._cache_lock:
            self._cache[ip] = location
        
        return location
    
    def _query_location(self, ip: str) -> str:
        """查询 IP 地理位置
        
        依次尝试多个 API，直到成功或全部失败
        
        Args:
            ip: IP 地址
            
        Returns:
            地理位置字符串，查询失败返回 "未知"
        """
        apis = [
            f'http://ip-api.com/json/{ip}?lang=zh-CN',
            f'https://ipapi.co/{ip}/json/',
        ]
        
        for api in apis:
            try:
                response = requests.get(api, timeout=Config.IP_QUERY_TIMEOUT, verify=False)
                if response.status_code == 200:
                    data = response.json()
                    location = self._parse_response(data)
                    if location:
                        return location
            except (requests.RequestException, json.JSONDecodeError, ValueError):
                continue
        
        return "未知"
    
    def batch_get_locations(self, ips: List[str], max_workers: int = 0) -> Dict[str, str]:
        """批量获取多个 IP 的地理位置
        
        使用多线程并发查询，提高效率
        
        Args:
            ips: IP 地址列表
            max_workers: 最大并发数，为0则使用配置值
            
        Returns:
            {ip: location} 字典
        """
        max_workers = max_workers or Config.IP_QUERY_WORKERS
        unique_ips = list(set(ips))
        results = {}
        
        with self._cache_lock:
            uncached_ips = [ip for ip in unique_ips if ip not in self._cache]
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ip = {executor.submit(self.get_location, ip): ip for ip in uncached_ips}
            
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    results[ip] = future.result()
                except Exception as e:
                    logger.debug(f"查询 IP {ip} 位置失败: {str(e)}")
                    results[ip] = "未知"
        
        with self._cache_lock:
            for ip in unique_ips:
                if ip in self._cache:
                    results[ip] = self._cache[ip]
        
        return results
    
    def _parse_response(self, data: Dict[str, Any]) -> Optional[str]:
        """解析 API 响应数据
        
        支持多种 API 响应格式
        
        Args:
            data: API 返回的 JSON 数据
            
        Returns:
            地理位置字符串
        """
        if 'country' in data:
            country = data.get('country', '')
            city = data.get('city', '')
            if city and city != country:
                return f"{country}-{city}"
            return country
        elif 'data' in data and isinstance(data['data'], dict):
            country = data['data'].get('country', '')
            province = data['data'].get('province', '')
            city = data['data'].get('city', '')
            parts = [p for p in [country, province, city] if p]
            return '-'.join(parts) if parts else None
        return None


class LinkRenamer:
    """链接重命名器
    
    用于修改代理链接中的备注/名称字段
    通常用于将节点备注改为 IP 归属地
    """
    
    def __init__(self):
        """初始化重命名器，创建 IP 查询器实例"""
        self.ip_finder = IPLocationFinder()
    
    def rename_link(self, link: str, new_name: str) -> str:
        """重命名代理链接
        
        根据协议类型选择对应的重命名方法
        
        Args:
            link: 代理链接
            new_name: 新的名称/备注
            
        Returns:
            重命名后的链接
        """
        if link.startswith('vmess://'):
            return self._rename_vmess(link, new_name)
        elif link.startswith(('vless://', 'trojan://', 'ss://')):
            return self._rename_url_based(link, new_name)
        return link
    
    def _rename_vmess(self, link: str, new_name: str) -> str:
        """重命名 vmess 链接
        
        vmess 链接的备注在 Base64 编码的 JSON 中的 'ps' 字段
        
        Args:
            link: vmess 链接
            new_name: 新名称
            
        Returns:
            重命名后的 vmess 链接
        """
        try:
            encoded = link.replace('vmess://', '')
            decoded = Base64Decoder.decode(encoded)
            if decoded:
                config = json.loads(decoded)
                config['ps'] = new_name
                vmess_str = json.dumps(config, separators=(',', ':'), ensure_ascii=False)
                return "vmess://" + base64.urlsafe_b64encode(vmess_str.encode('utf-8')).decode()
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as e:
            logger.debug(f"重命名 vmess 链接失败: {str(e)}")
            pass
        return link
    
    def _rename_url_based(self, link: str, new_name: str) -> str:
        """重命名 URL 格式的链接
        
        适用于 vless, trojan, ss 等协议
        备注在 URL 的 fragment 部分 (#后面的内容)
        
        Args:
            link: 代理链接
            new_name: 新名称
            
        Returns:
            重命名后的链接
        """
        try:
            if '#' in link:
                base, _ = link.rsplit('#', 1)
            else:
                base = link
            return f"{base}#{quote(new_name, safe='')}"
        except (ValueError, AttributeError) as e:
            logger.debug(f"重命名 URL 链接失败: {str(e)}")
            pass
        return link
    
    def rename_node_by_ip(self, link: str, ip: str) -> str:
        """根据 IP 归属地重命名节点
        
        Args:
            link: 代理链接
            ip: IP 地址
            
        Returns:
            重命名后的链接
        """
        location = self.ip_finder.get_location(ip)
        return self.rename_link(link, location)


class NodeTester:
    """节点测试器
    
    用于测试代理节点的可用性和延迟
    支持多种协议: vmess, vless, trojan, shadowsocks, socks5, http
    """
    
    def __init__(self, timeout: int = 10, max_workers: int = 20):
        """初始化测试器
        
        Args:
            timeout: 连接超时时间 (秒)
            max_workers: 最大并发测试数
        """
        self.timeout = timeout
        self.max_workers = max_workers
    
    @contextmanager
    def _temp_v2ray_process(self, config: Dict, local_port: int):
        """临时 v2ray 进程上下文管理器
        
        自动管理 v2ray 进程的启动、清理和临时配置文件的删除
        
        Args:
            config: v2ray 配置字典
            local_port: 本地代理端口
            
        Yields:
            进程对象或 None
        """
        config_file = None
        v2ray_process = None
        
        try:
            # 创建临时配置文件
            config_file = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
            json.dump(config, config_file)
            config_file.close()
            
            # 查找 v2ray 可执行文件
            v2ray_cmd = self._find_v2ray_cmd()
            if not v2ray_cmd:
                yield None
                return
            
            # 启动进程
            v2ray_process = subprocess.Popen(
                [v2ray_cmd, 'run', '-c', config_file.name],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            yield v2ray_process
            
        finally:
            # 清理进程
            if v2ray_process:
                try:
                    v2ray_process.terminate()
                    v2ray_process.wait(timeout=2)
                except Exception:
                    try:
                        v2ray_process.kill()
                    except Exception:
                        pass
            
            # 删除临时文件
            if config_file and os.path.exists(config_file.name):
                try:
                    os.unlink(config_file.name)
                except Exception:
                    pass
    
    def test_tcp_latency(self, host: str, port: int) -> Optional[int]:
        """测试 TCP 连接延迟
        
        通过 TCP 三次握手测量延迟
        
        Args:
            host: 主机地址
            port: 端口号
            
        Returns:
            延迟 (毫秒)，连接失败返回 None
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            start_time = time.time()
            result = sock.connect_ex((host, port))
            end_time = time.time()
            sock.close()
            if result == 0:
                latency_ms = int((end_time - start_time) * 1000)
                return latency_ms
            return None
        except socket.error:
            return None
    
    def test_port(self, host: str, port: int) -> bool:
        """测试端口是否开放
        
        Args:
            host: 主机地址
            port: 端口号
            
        Returns:
            端口开放返回 True
        """
        return self.test_tcp_latency(host, port) is not None
    
    def test_proxy_connection(self, proxy_type: str, host: str, port: int) -> bool:
        """测试代理连接
        
        根据代理类型选择对应的测试方法
        
        Args:
            proxy_type: 代理类型 (socks5, http)
            host: 主机地址
            port: 端口号
            
        Returns:
            代理可用返回 True
        """
        try:
            if proxy_type == 'socks5':
                return self._test_socks5_proxy(host, port)
            elif proxy_type == 'http':
                return self._test_http_proxy(host, port)
            else:
                return self.test_port(host, port)
        except Exception:
            return self.test_port(host, port)
    
    def _test_socks5_proxy(self, host: str, port: int) -> bool:
        """测试 SOCKS5 代理
        
        通过代理请求 gstatic.com 验证可用性
        
        Args:
            host: 代理地址
            port: 代理端口
            
        Returns:
            代理可用返回 True
        """
        try:
            proxies = {
                'http': f'socks5://{host}:{port}',
                'https': f'socks5://{host}:{port}'
            }
            response = requests.get(
                'http://www.gstatic.com/generate_204',
                timeout=self.timeout,
                proxies=proxies,
                verify=False
            )
            return response.status_code in [200, 204]
        except Exception:
            return False
    
    def _test_http_proxy(self, host: str, port: int) -> bool:
        """测试 HTTP 代理
        
        通过代理请求 gstatic.com 验证可用性
        
        Args:
            host: 代理地址
            port: 代理端口
            
        Returns:
            代理可用返回 True
        """
        try:
            proxies = {
                'http': f'http://{host}:{port}',
                'https': f'http://{host}:{port}'
            }
            response = requests.get(
                'http://www.gstatic.com/generate_204',
                timeout=self.timeout,
                proxies=proxies,
                verify=False
            )
            return response.status_code in [200, 204]
        except Exception:
            return False
    
    def _test_shadowsocks_proxy(self, link: str) -> Tuple[bool, Optional[int]]:
        """测试 Shadowsocks 代理
        
        通过原始 socket 连接测试
        
        Args:
            link: ss 链接
            
        Returns:
            元组 (是否可用, 延迟毫秒)
        """
        try:
            parsed = urlparse(link.replace('ss://', 'http://'))
            userinfo = parsed.username
            if not userinfo:
                return False, None
            
            try:
                decoded = base64.urlsafe_b64decode(userinfo + '==')
                method, password = decoded.decode().split(':', 1)
            except Exception:
                return False, None
            
            server = parsed.hostname
            port = parsed.port
            
            if not server or not port:
                return False, None
            
            start_time = time.time()
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            try:
                sock.connect((server, port))
                
                key = hashlib.md5(password.encode()).digest()
                
                data = b'\x03\x01'
                data += struct.pack('!H', 80)
                data += b'cp.cloudflare.com'
                
                if method == 'aes-256-gcm':
                    import Crypto.Cipher.AES as AES
                    cipher = AES.new(key, AES.MODE_GCM, nonce=b'\x00' * 12)
                    encrypted = cipher.encrypt(data)
                    sock.send(encrypted)
                else:
                    sock.send(data)
                
                response = sock.recv(1024)
                latency = int((time.time() - start_time) * 1000)
                
                sock.close()
                
                if response:
                    return True, latency
                return False, None
                
            except Exception:
                sock.close()
                return False, None
                
        except Exception:
            return False, None
    
    _v2ray_cmd_cache: Optional[str] = None
    
    def _find_v2ray_cmd(self) -> Optional[str]:
        """查找 v2ray/xray 可执行文件
        
        在多个可能的位置搜索，找到后缓存结果
        
        Returns:
            可执行文件路径，未找到返回 None
        """
        if self._v2ray_cmd_cache is not None:
            return self._v2ray_cmd_cache
        
        v2ray_paths = [
            'v2ray', 'xray',
            os.path.expanduser('~\\Tools\\xray\\xray.exe'),
            os.path.expanduser('~\\Tools\\v2ray\\v2ray.exe'),
            'C:\\Program Files\\v2ray\\v2ray.exe',
            'C:\\Program Files\\xray\\xray.exe',
        ]
        
        for cmd in v2ray_paths:
            try:
                if os.path.isabs(cmd):
                    if os.path.exists(cmd):
                        NodeTester._v2ray_cmd_cache = cmd
                        return cmd
                else:
                    result = subprocess.run([cmd, 'version'], capture_output=True, timeout=2)
                    if result.returncode == 0:
                        NodeTester._v2ray_cmd_cache = cmd
                        return cmd
            except Exception:
                continue
        
        return None
    
    def _test_vmess_proxy(self, link: str) -> Tuple[bool, Optional[int]]:
        """测试 vmess/vless/trojan 代理
        
        通过启动 xray/v2ray 进程创建本地 SOCKS5 代理，
        然后通过该代理请求目标网站验证可用性
        
        Args:
            link: 代理链接
            
        Returns:
            元组 (是否可用, 延迟毫秒)
        """
        local_port = random.randint(10000, 60000)
        config = self._generate_v2ray_config(link, local_port)
        
        if not config:
            return False, None
        
        with self._temp_v2ray_process(config, local_port) as v2ray_process:
            if v2ray_process is None:
                return False, None
            
            time.sleep(Config.V2RAY_STARTUP_DELAY)
            
            if v2ray_process.poll() is not None:
                _, stderr = v2ray_process.communicate()
                logger.warning(f"xray启动失败: {stderr.decode()[:200]}")
                return False, None
            
            local_socks = socks.socksocket()
            local_socks.set_proxy(socks.SOCKS5, "127.0.0.1", local_port)
            local_socks.settimeout(self.timeout)
            
            try:
                start_time = time.time()
                local_socks.connect(("cp.cloudflare.com", 80))
                local_socks.send(b"GET / HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
                response = local_socks.recv(1024)
                latency = int((time.time() - start_time) * 1000)
                local_socks.close()
                
                if b"200" in response or b"204" in response or b"301" in response or b"302" in response:
                    return True, latency
                return False, None
            except Exception as e:
                logger.warning(f"代理连接失败: {str(e)[:100]}")
                return False, None
    
    def _generate_v2ray_config(self, link: str, local_port: int) -> Optional[Dict]:
        """生成 xray/v2ray 配置
        
        根据链接类型生成对应的配置文件
        
        Args:
            link: 代理链接
            local_port: 本地 SOCKS5 代理端口
            
        Returns:
            配置字典
        """
        try:
            if link.startswith('vmess://'):
                return self._parse_vmess_link(link, local_port)
            elif link.startswith('vless://'):
                return self._parse_vless_link(link, local_port)
            elif link.startswith('trojan://'):
                return self._parse_trojan_link(link, local_port)
        except (ValueError, KeyError, AttributeError, json.JSONDecodeError) as e:
            logger.debug(f"生成 v2ray 配置失败: {str(e)}")
            pass
        return None
    
    def _parse_vmess_link(self, link: str, local_port: int) -> Optional[Dict]:
        """解析 vmess 链接生成 xray 配置
        
        Args:
            link: vmess 链接
            local_port: 本地代理端口
            
        Returns:
            xray 配置字典
        """
        try:
            encoded = link.replace('vmess://', '')
            decoded = Base64Decoder.decode(encoded)
            if not decoded:
                return None
            config = json.loads(decoded)
            
            tls = config.get('tls', 'none')
            stream_settings = {
                "network": config.get('net', 'tcp')
            }
            
            if tls and tls != 'none':
                stream_settings["security"] = tls
                stream_settings["tlsSettings"] = {"serverName": config.get('host', '')}
            
            if config.get('net') == 'ws':
                stream_settings["wsSettings"] = {"path": config.get('path', '/')}
            
            return {
                "inbounds": [{
                    "port": local_port,
                    "protocol": "socks",
                    "settings": {"udp": True}
                }],
                "outbounds": [{
                    "protocol": "vmess",
                    "settings": {
                        "vnext": [{
                            "address": config.get('add', ''),
                            "port": int(config.get('port', 443)),
                            "users": [{
                                "id": config.get('id', ''),
                                "alterId": int(config.get('aid', 0))
                            }]
                        }]
                    },
                    "streamSettings": stream_settings
                }]
            }
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            logger.debug(f"解析 vmess 链接失败: {str(e)}")
            return None
    
    def _parse_vless_link(self, link: str, local_port: int) -> Optional[Dict]:
        """解析 vless 链接生成 xray 配置
        
        Args:
            link: vless 链接
            local_port: 本地代理端口
            
        Returns:
            xray 配置字典
        """
        try:
            if '#' in link:
                base, _ = link.rsplit('#', 1)
            else:
                base = link
            
            parsed = urlparse(base)
            query = parse_qs(parsed.query)
            
            uuid = parsed.username
            address = parsed.hostname
            port = parsed.port
            
            security = query.get('security', ['none'])[0]
            network = query.get('type', ['tcp'])[0]
            flow = query.get('flow', [''])[0]
            sni = query.get('sni', [''])[0]
            fp = query.get('fp', ['chrome'])[0]
            pbk = query.get('pbk', [''])[0]
            sid = query.get('sid', [''])[0]
            
            outbound = {
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": address,
                        "port": port,
                        "users": [{"id": uuid, "flow": flow, "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": network
                }
            }
            
            if security == 'reality':
                outbound["streamSettings"]["security"] = "reality"
                outbound["streamSettings"]["realitySettings"] = {
                    "serverName": sni,
                    "fingerprint": fp,
                    "publicKey": pbk,
                    "shortId": sid
                }
            elif security == 'tls':
                outbound["streamSettings"]["security"] = "tls"
                outbound["streamSettings"]["tlsSettings"] = {
                    "serverName": sni,
                    "fingerprint": fp
                }
            
            return {
                "inbounds": [{
                    "port": local_port,
                    "protocol": "socks",
                    "settings": {"udp": True}
                }],
                "outbounds": [outbound]
            }
        except (ValueError, KeyError, AttributeError) as e:
            logger.debug(f"解析 vless 链接失败: {str(e)}")
            return None
    
    def _parse_trojan_link(self, link: str, local_port: int) -> Optional[Dict]:
        """解析 trojan 链接生成 xray 配置
        
        Args:
            link: trojan 链接
            local_port: 本地代理端口
            
        Returns:
            xray 配置字典
        """
        try:
            if '#' in link:
                base, _ = link.rsplit('#', 1)
            else:
                base = link
            
            parsed = urlparse(base)
            password = parsed.username
            address = parsed.hostname
            port = parsed.port
            
            return {
                "inbounds": [{
                    "port": local_port,
                    "protocol": "socks",
                    "settings": {"udp": True}
                }],
                "outbounds": [{
                    "protocol": "trojan",
                    "settings": {
                        "servers": [{
                            "address": address,
                            "port": port,
                            "password": password
                        }]
                    }
                }]
            }
        except (ValueError, AttributeError) as e:
            logger.debug(f"解析 trojan 链接失败: {str(e)}")
            return None
    
    def test_node(self, node: NodeInfo) -> NodeTestResult:
        """测试单个节点
        
        先测试 TCP 连通性，再根据协议类型测试代理功能
        
        Args:
            node: 节点信息
            
        Returns:
            测试结果
        """
        host, port, _ = LinkParser.parse(node.link)
        
        if not host or not port:
            return NodeTestResult(
                protocol=node.protocol,
                remark=node.remark,
                link=node.link,
                source=node.source
            )
        
        ping_time = self.test_tcp_latency(host, port)
        is_available = False
        
        if node.protocol == 'shadowsocks':
            is_available, proxy_latency = self._test_shadowsocks_proxy(node.link)
            if is_available and proxy_latency:
                ping_time = proxy_latency
        elif node.protocol in ['vmess', 'vless', 'trojan']:
            is_available, proxy_latency = self._test_vmess_proxy(node.link)
            if is_available and proxy_latency:
                ping_time = proxy_latency
        else:
            is_available = self.test_proxy_connection(node.protocol, host, port)
        
        return NodeTestResult(
            protocol=node.protocol,
            remark=node.remark,
            link=node.link,
            host=host,
            port=port,
            ping=ping_time,
            available=is_available,
            source=node.source
        )
    
    def test_nodes(self, nodes: List[NodeInfo]) -> List[NodeTestResult]:
        """批量测试节点
        
        使用线程池并发测试，实时输出进度
        
        Args:
            nodes: 节点列表
            
        Returns:
            测试结果列表
        """
        results = []
        total = len(nodes)
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_node = {executor.submit(self.test_node, node): node for node in nodes}
            
            for i, future in enumerate(as_completed(future_to_node), 1):
                result = future.result()
                results.append(result)
                self._print_result(result, i, total)
        
        return results
    
    def _print_result(self, result: NodeTestResult, current: int = 0, total: int = 0) -> None:
        """打印测试结果
        
        Args:
            result: 测试结果
            current: 当前进度
            total: 总数
        """
        status = "✓" if result.available else "✗"
        ping_str = f"{result.ping}ms" if result.ping is not None else "N/A"
        host_port = f"{result.host}:{result.port}" if result.host and result.port else "未知"
        progress = f"[{current}/{total}] " if total > 0 else ""
        logger.info(f"{progress}{status} {result.protocol}: {host_port} - {ping_str} - {result.remark or '无备注'}")


class DataProcessor:
    """数据处理工具类
    
    提供数据保存、加载、分类等静态方法
    """
    
    @staticmethod
    def save_json(data: Any, filepath: str) -> bool:
        """保存数据到 JSON 文件
        
        Args:
            data: 要保存的数据
            filepath: 文件路径
            
        Returns:
            保存成功返回 True
        """
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            return True
        except Exception as e:
            logger.error(f"保存JSON文件时出错: {str(e)}")
            return False
    
    @staticmethod
    def load_json(filepath: str) -> Optional[Any]:
        """从 JSON 文件加载数据
        
        Args:
            filepath: 文件路径
            
        Returns:
            加载的数据，失败返回 None
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"文件不存在: {filepath}")
        except json.JSONDecodeError:
            logger.error(f"文件格式错误: {filepath}")
        return None
    
    @staticmethod
    def load_existing_nodes() -> List[NodeInfo]:
        """从分类文件加载现有节点
        
        从 v2.txt, http.txt, socks5.txt, trojan.txt, ss.txt 读取节点
        
        Returns:
            节点列表
        """
        nodes: List[NodeInfo] = []
        file_protocol_map = {
            'v2.txt': ['vmess', 'vless'],
            'http.txt': ['http'],
            'socks5.txt': ['socks5', 'socks'],
            'trojan.txt': ['trojan'],
            'ss.txt': ['shadowsocks']
        }
        
        for filename, protocols in file_protocol_map.items():
            if not os.path.exists(filename):
                continue
            
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    links = [line.strip() for line in f if line.strip()]
                
                for link in links:
                    protocol = LinkParser.detect_protocol(link)
                    if protocol:
                        host, port, _ = LinkParser.parse(link)
                        nodes.append(NodeInfo(
                            protocol=protocol,
                            remark='',
                            port=str(port) if port else '',
                            link=link,
                            source=host or ''
                        ))
            except Exception as e:
                logger.error(f"读取 {filename} 时出错: {str(e)}")
        
        return nodes
    
    @staticmethod
    def classify_and_save(nodes: List[NodeInfo], output_dir: str = '.') -> None:
        """按协议分类保存节点
        
        将节点按协议类型分别保存到不同文件
        
        Args:
            nodes: 节点列表
            output_dir: 输出目录
        """
        links_dict: Dict[str, List[str]] = {
            fname: [] for fname in set(PROTOCOL_FILE_MAP.values())
        }
        
        for node in nodes:
            fname = PROTOCOL_FILE_MAP.get(node.protocol.lower())
            if fname:
                links_dict[fname].append(node.link)
        
        for fname, links in links_dict.items():
            filepath = f"{output_dir}/{fname}"
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write('\n'.join(links))
            logger.info(f"已写入 {fname}，共 {len(links)} 条链接")


class ReportGenerator:
    """报告生成器
    
    生成测试结果报告和可用节点报告
    """
    
    @staticmethod
    def generate_test_report(results: List[NodeTestResult], output_path: str = 'test_results.json') -> None:
        """生成测试结果 JSON 报告
        
        Args:
            results: 测试结果列表
            output_path: 输出文件路径
        """
        report_data = [
            {
                'protocol': r.protocol,
                'remark': r.remark,
                'link': r.link,
                'host': r.host,
                'port': r.port,
                'ping': r.ping,
                'available': r.available
            }
            for r in results
        ]
        DataProcessor.save_json(report_data, output_path)
    
    @staticmethod
    def generate_available_report(results: List[NodeTestResult], output_path: str = 'available_nodes.txt') -> None:
        """生成可用节点文本报告
        
        包含统计信息和按协议分类的节点列表
        
        Args:
            results: 测试结果列表
            output_path: 输出文件路径
        """
        available = [r for r in results if r.available]
        unavailable = [r for r in results if not r.available]
        
        available.sort(key=lambda x: x.ping if x.ping is not None else float('inf'))
        
        protocol_stats = ReportGenerator._calculate_stats(available)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("=== 可用节点报告 ===\n\n")
            f.write(f"总节点数: {len(results)}\n")
            f.write(f"可用节点数: {len(available)}\n")
            f.write(f"不可用节点数: {len(unavailable)}\n\n")
            
            sorted_protocols = sorted(
                protocol_stats.items(),
                key=lambda x: x[1]['avg_ping']
            )
            
            for protocol, stats in sorted_protocols:
                f.write(f"\n{protocol.upper()} 协议:\n")
                f.write(f"可用节点数: {stats['count']}\n")
                f.write(f"平均延迟: {stats['avg_ping']:.2f}ms\n")
                f.write("\n节点列表:\n")
                
                for node in stats['nodes']:
                    ping_str = f"{node.ping}ms" if node.ping is not None else "未知"
                    host_port = f"{node.host}:{node.port}" if node.host and node.port else "未知"
                    f.write(f"  {host_port} - 延迟: {ping_str} - {node.remark}\n")
                    f.write(f"    链接: {node.link}\n")
                f.write("-" * 50 + "\n")
    
    @staticmethod
    def _calculate_stats(nodes: List[NodeTestResult]) -> Dict[str, Dict[str, Any]]:
        """计算各协议的统计数据
        
        Args:
            nodes: 可用节点列表
            
        Returns:
            {协议: {count, total_ping, avg_ping, nodes}} 字典
        """
        stats: Dict[str, Dict[str, Any]] = {}
        
        for node in nodes:
            protocol = node.protocol
            if protocol not in stats:
                stats[protocol] = {'count': 0, 'total_ping': 0, 'nodes': []}
            
            stats[protocol]['count'] += 1
            if node.ping is not None:
                stats[protocol]['total_ping'] += node.ping
            stats[protocol]['nodes'].append(node)
        
        for protocol, data in stats.items():
            count = data['count']
            data['avg_ping'] = data['total_ping'] / count if count > 0 else 0
            data['nodes'].sort(key=lambda x: x.ping if x.ping is not None else float('inf'))
        
        return stats


def _fetch_single_api(api: str) -> Tuple[str, List[NodeInfo]]:
    """处理单个 x-ui 面板
    
    尝试登录面板并获取节点信息
    
    Args:
        api: 面板地址 (ip:port)
        
    Returns:
        元组 (面板地址, 节点列表)
    """
    nodes: List[NodeInfo] = []
    logger.info(f"正在处理: {api}")
    xui = XUI(f'http://{api}')
    
    if not xui.login():
        logger.warning(f"登录失败，跳过: {api}")
        return api, nodes
    
    logger.info(f"登录成功: {api}")
    
    data = xui.get_inbound_list()
    if not data:
        logger.warning("获取列表失败")
        return api, nodes
    
    nodes = xui.generate_links(data)
    if nodes:
        logger.info(f"共获取到 {len(nodes)} 条链接")
        for node in nodes:
            logger.debug(f"协议: {node.protocol}  备注: {node.remark}  端口: {node.port}\n链接: {node.link}")
    
    return api, nodes


def fetch_data_from_quake(api_key: str = "", max_results: int = 0, max_workers: int = 0) -> List[NodeInfo]:
    """从 Quake API 获取 x-ui 面板数据
    
    搜索暴露的 x-ui 面板，尝试登录并爬取节点
    
    Args:
        api_key: Quake API 密钥，为空则使用环境变量 QUAKE_API_KEY
        max_results: 最大搜索结果数，为0则使用配置值
        max_workers: 并发线程数，为0则使用配置值
        
    Returns:
        获取到的节点列表
    """
    # 使用传入参数或配置值
    key = api_key or Config.QUAKE_API_KEY
    max_results = max_results or Config.MAX_SEARCH_RESULTS
    max_workers = max_workers or Config.MAX_WORKERS
    
    if not key:
        logger.error("错误: 未配置 Quake API Key")
        logger.error("请设置环境变量 QUAKE_API_KEY 或通过参数传入")
        return []
    
    logger.info("正在通过 360 Quake API 搜索 x-ui 面板...")
    quake = QuakeAPI(key)
    apis = quake.search_xui_panels(max_results)
    
    if not apis:
        logger.warning("未找到任何 x-ui 面板")
        return []
    
    logger.info(f"共找到 {len(apis)} 个 x-ui 面板地址")
    
    all_nodes: List[NodeInfo] = []
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_api = {executor.submit(_fetch_single_api, api): api for api in apis}
        
        for future in as_completed(future_to_api):
            api, nodes = future.result()
            all_nodes.extend(nodes)
    
    if all_nodes:
        nodes_data = [
            {'protocol': n.protocol, 'remark': n.remark, 'port': n.port, 'link': n.link, 'source': n.source}
            for n in all_nodes
        ]
        DataProcessor.save_json(nodes_data, 'data')
        logger.info(f"数据已保存到data文件，共 {len(all_nodes)} 条记录")
    else:
        logger.warning("没有获取到任何数据")
    
    return all_nodes


def test_existing_nodes() -> List[NodeInfo]:
    """测试现有节点文件中的节点
    
    从分类文件加载节点并测试可用性
    
    Returns:
        可用的节点列表
    """
    existing_nodes = DataProcessor.load_existing_nodes()
    if not existing_nodes:
        logger.warning("没有找到现有节点文件")
        return []
    
    logger.info(f"从分类文件加载了 {len(existing_nodes)} 个现有节点")
    logger.info("开始测试现有节点...")
    
    tester = NodeTester(timeout=Config.NODE_TEST_TIMEOUT, max_workers=Config.MAX_WORKERS)
    results = tester.test_nodes(existing_nodes)
    
    available_nodes = [
        NodeInfo(
            protocol=r.protocol,
            remark=r.remark,
            port=str(r.port) if r.port else '',
            link=r.link,
            source=r.host or ''
        )
        for r in results if r.available
    ]
    
    logger.info(f"现有节点测试完成，可用: {len(available_nodes)}/{len(existing_nodes)}")
    return available_nodes


def merge_and_test_nodes(existing_nodes: List[NodeInfo], new_nodes: List[NodeInfo]) -> List[NodeTestResult]:
    """合并并测试节点
    
    将现有节点和新爬取的节点合并后统一测试
    
    Args:
        existing_nodes: 现有节点列表
        new_nodes: 新爬取的节点列表
        
    Returns:
        测试结果列表
    """
    all_nodes = existing_nodes + new_nodes
    logger.info(f"合并节点总数: {len(all_nodes)} (现有: {len(existing_nodes)}, 新增: {len(new_nodes)})")
    
    logger.info("开始测试所有节点...")
    tester = NodeTester(timeout=Config.NODE_TEST_TIMEOUT, max_workers=Config.MAX_WORKERS)
    results = tester.test_nodes(all_nodes)
    
    return results


def filter_best_nodes(results: List[NodeTestResult]) -> List[NodeTestResult]:
    """筛选最佳节点
    
    同一 IP 同一协议只保留延迟最低的节点
    
    Args:
        results: 测试结果列表
        
    Returns:
        筛选后的节点列表
    """
    available_nodes = [r for r in results if r.available]
    
    if not available_nodes:
        return []
    
    best_nodes: Dict[Tuple[str, str], NodeTestResult] = {}
    for node in available_nodes:
        if not node.host:
            continue
        key = (node.host, node.protocol)
        if key not in best_nodes:
            best_nodes[key] = node
        else:
            current_best = best_nodes[key]
            current_ping = current_best.ping if current_best.ping is not None else float('inf')
            node_ping = node.ping if node.ping is not None else float('inf')
            if node_ping < current_ping:
                best_nodes[key] = node
    
    filtered = list(best_nodes.values())
    logger.info(f"可用节点: {len(available_nodes)}，去重后: {len(filtered)}")
    return filtered


def save_all_results(results: List[NodeTestResult], filtered_nodes: List[NodeTestResult]) -> None:
    """保存所有结果
    
    生成报告、重命名节点、分类保存、复制到目标位置
    
    Args:
        results: 所有测试结果
        filtered_nodes: 筛选后的节点
    """
    ReportGenerator.generate_test_report(results, 'test_results.json')
    ReportGenerator.generate_available_report(results, 'available_nodes.txt')
    
    renamer = LinkRenamer()
    renamed_nodes: List[Dict[str, Any]] = []
    
    hosts = [node.host for node in filtered_nodes if node.host]
    ip_finder = IPLocationFinder()
    locations = ip_finder.batch_get_locations(hosts)
    
    for node in filtered_nodes:
        if not node.host:
            continue
        location = locations.get(node.host, "未知")
        new_link = renamer.rename_link(node.link, location)
        renamed_nodes.append({
            'protocol': node.protocol,
            'remark': location,
            'port': node.port,
            'link': new_link,
            'host': node.host,
            'ping': node.ping,
            'source': node.source
        })
    
    DataProcessor.save_json(renamed_nodes, 'renamed_nodes.json')
    
    nodes_for_classify = [
        NodeInfo(
            protocol=n['protocol'],
            remark=n['remark'],
            port=str(n['port']),
            link=n['link']
        )
        for n in renamed_nodes
    ]
    DataProcessor.classify_and_save(nodes_for_classify, Config.OUTPUT_DIR)
    
    # 将 v2.txt 内容覆盖写入目标文件
    _copy_v2_to_target()
    
    logger.info("结果已保存:")
    logger.info("  - test_results.json")
    logger.info("  - available_nodes.txt")
    logger.info("  - renamed_nodes.json")
    logger.info("  - 分类文件 (v2.txt, http.txt, socks5.txt, trojan.txt, ss.txt)")


def _copy_v2_to_target() -> None:
    """将 v2.txt 内容覆盖写入目标文件
    
    内部辅助函数，用于将生成的 v2.txt 内容写入到配置的目标路径
    """
    if not Config.TARGET_COPY_PATH or not os.path.exists('v2.txt'):
        return
    
    target_dir = os.path.dirname(Config.TARGET_COPY_PATH)
    
    # 检查目标目录是否存在（空目录表示当前目录）
    if not target_dir or os.path.exists(target_dir):
        try:
            # 读取 v2.txt 内容并覆盖写入目标文件
            with open('v2.txt', 'r', encoding='utf-8') as src:
                content = src.read()
            with open(Config.TARGET_COPY_PATH, 'w', encoding='utf-8') as dst:
                dst.write(content)
            logger.info(f"v2.txt 内容已覆盖写入 {Config.TARGET_COPY_PATH}")
        except IOError as e:
            logger.error(f"写入目标文件失败: {str(e)}")
    else:
        logger.warning(f"目标目录不存在: {target_dir}")


def run() -> None:
    """主运行函数
    
    执行完整的爬取、测试、筛选、保存流程
    """
    existing_nodes = test_existing_nodes()
    
    logger.info("开始爬取新数据...")
    new_nodes = fetch_data_from_quake()
    
    if not existing_nodes and not new_nodes:
        logger.warning("没有可用的节点")
        return
    
    results = merge_and_test_nodes(existing_nodes, new_nodes)
    
    available_count = sum(1 for r in results if r.available)
    logger.info(f"测试完成！总节点: {len(results)}，可用: {available_count}")
    
    filtered_nodes = filter_best_nodes(results)
    
    if filtered_nodes:
        save_all_results(results, filtered_nodes)
    else:
        logger.warning("没有可用的节点")


def parse_args() -> argparse.Namespace:
    """解析命令行参数
    
    Returns:
        解析后的参数命名空间
    """
    parser = argparse.ArgumentParser(
        description='X-UI 面板节点爬取与测试工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 使用默认配置运行
  python x-ui.py
  
  # 指定 API 密钥
  python x-ui.py --api-key YOUR_API_KEY
  
  # 指定输出路径
  python x-ui.py --output C:\\path\\to\\output.txt
  
  # 限制搜索结果数量
  python x-ui.py --max-results 1000
  
  # 启用调试模式
  python x-ui.py --debug
  
  # 生成默认配置文件
  python x-ui.py --init-config
        """
    )
    
    # API 配置
    parser.add_argument(
        '--api-key', '-k',
        type=str,
        default='',
        help='Quake API 密钥 (优先级高于环境变量和配置文件)'
    )
    
    # 输出配置
    parser.add_argument(
        '--output', '-o',
        type=str,
        default='',
        help='v2.txt 输出目标文件路径 (优先级高于环境变量和配置文件)'
    )
    
    # 搜索配置
    parser.add_argument(
        '--max-results', '-m',
        type=int,
        default=0,
        help='最大搜索结果数 (默认: 10000)'
    )
    
    parser.add_argument(
        '--max-workers', '-w',
        type=int,
        default=0,
        help='最大并发线程数 (默认: 20)'
    )
    
    # 配置文件
    parser.add_argument(
        '--config', '-c',
        type=str,
        default='config.json',
        help='配置文件路径 (默认: config.json)'
    )
    
    parser.add_argument(
        '--init-config',
        action='store_true',
        help='生成默认配置文件'
    )
    
    # 调试选项
    parser.add_argument(
        '--debug', '-d',
        action='store_true',
        help='启用调试模式，输出详细日志'
    )
    
    return parser.parse_args()


def main() -> None:
    """程序入口函数
    
    处理命令行参数、加载配置、运行主程序
    """
    # 解析命令行参数
    args = parse_args()
    
    # 设置日志级别
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.debug("调试模式已启用")
    
    # 生成默认配置文件
    if args.init_config:
        Config.create_default_config(args.config)
        return
    
    # 加载配置文件
    if os.path.exists(args.config):
        Config.load_from_file(args.config)
    
    # 命令行参数覆盖配置 (优先级最高)
    if args.api_key:
        Config.QUAKE_API_KEY = args.api_key
        logger.debug(f"使用命令行指定的 API 密钥")
    
    if args.output:
        Config.TARGET_COPY_PATH = args.output
        logger.debug(f"使用命令行指定的输出路径: {args.output}")
    
    if args.max_results > 0:
        Config.MAX_SEARCH_RESULTS = args.max_results
        logger.debug(f"使用命令行指定的最大结果数: {args.max_results}")
    
    if args.max_workers > 0:
        Config.MAX_WORKERS = args.max_workers
        logger.debug(f"使用命令行指定的并发数: {args.max_workers}")
    
    # 运行主程序
    run()


if __name__ == '__main__':
    main()
