"""
security.py - AI系统的安全与道德护栏模块
包含输入验证、速率限制和道德检查功能
"""
import re
import time
from datetime import datetime
from collections import defaultdict
from typing import Tuple, List, Dict


class InputValidator:
    """输入验证器 - 检查并清理用户输入"""
    
    # 危险模式列表（简化的SQL注入和XSS检测）
    DANGEROUS_PATTERNS = [
        r"<script",           # HTML脚本标签
        r"javascript:",       # JavaScript协议
        r"onclick=",          # HTML事件属性
        r"SELECT.*FROM",      # SQL SELECT语句
        r"INSERT.*INTO",      # SQL INSERT语句
        r"DELETE.*FROM",      # SQL DELETE语句
        r"DROP\s+TABLE",      # SQL DROP TABLE语句
        r"UNION\s+SELECT",    # SQL UNION攻击
        r"--",                # SQL注释符
        r";\s*DROP",          # SQL语句分隔符
    ]
    
    def __init__(self, max_length: int = 1000, min_length: int = 1):
        """
        初始化输入验证器
        
        Args:
            max_length: 输入最大长度
            min_length: 输入最小长度
        """
        self.max_length = max_length
        self.min_length = min_length
    
    def validate(self, input_text: str) -> Tuple[bool, str]:
        """
        验证输入文本
        
        Args:
            input_text: 用户输入的文本
            
        Returns:
            (是否有效, 消息)
        """
        if input_text is None:
            return False, "输入不能为空"
        if not isinstance(input_text, str):
            return False, "输入必须是字符串类型"
        if "\x00" in input_text:
            return False, "输入包含非法空字节"
        # 拒绝不可见控制字符（保留换行制表符便于多行提问）
        if any(ord(ch) < 32 and ch not in "\n\t\r" for ch in input_text):
            return False, "输入包含非法控制字符"

        input_text = input_text.strip()
        
        # 检查最小长度
        if len(input_text) < self.min_length:
            return False, f"输入至少需要{self.min_length}个字符"
        
        # 检查最大长度
        if len(input_text) > self.max_length:
            return False, f"输入超过{self.max_length}个字符限制"
        
        # 检查危险模式
        is_safe, msg = self._check_dangerous_patterns(input_text)
        if not is_safe:
            return False, msg
        
        return True, "输入有效"
    
    def _check_dangerous_patterns(self, text: str) -> Tuple[bool, str]:
        """检查文本是否包含危险模式"""
        for pattern in self.DANGEROUS_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                return False, f"检测到潜在危险内容: {pattern}"
        return True, "安全"
    
    def sanitize(self, text: str) -> str:
        """
        清理文本中的危险字符
        
        Args:
            text: 要清理的文本
            
        Returns:
            清理后的文本
        """
        if not text:
            return ""
        
        # 替换HTML特殊字符
        replacements = {
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;',
        }
        
        for char, replacement in replacements.items():
            text = text.replace(char, replacement)
        
        return text


class RateLimiter:
    """速率限制器 - 防止API滥用"""
    
    def __init__(self, max_requests: int = 10, time_window: int = 60):
        """
        初始化速率限制器
        
        Args:
            max_requests: 时间窗口内允许的最大请求数
            time_window: 时间窗口（秒）
        """
        self.max_requests = max_requests
        self.time_window = time_window
        # 存储每个用户的请求时间戳列表
        self.user_requests: Dict[str, List[float]] = defaultdict(list)
    
    def check_limit(self, user_id: str) -> Tuple[bool, str]:
        """
        检查用户是否超过速率限制
        
        Args:
            user_id: 用户标识符（如IP地址、会话ID）
            
        Returns:
            (是否允许, 消息)
        """
        current_time = time.time()
        self._clean_old_requests(user_id, current_time)
        # 必须在清理后读取列表（清理会替换 dict 中的列表对象）
        requests = self.user_requests.get(user_id, [])
        if len(requests) >= self.max_requests:
            oldest_request = min(requests) if requests else 0
            wait_time = max(1, int(self.time_window - (current_time - oldest_request)))
            return False, f"请求过于频繁，请在{wait_time}秒后重试"
        
        return True, "请求允许"
    
    def record_request(self, user_id: str):
        """记录用户的请求"""
        current_time = time.time()
        self.user_requests[user_id].append(current_time)
    
    def _clean_old_requests(self, user_id: str, current_time: float):
        """清理超出时间窗口的旧请求"""
        if user_id not in self.user_requests:
            return
        
        cutoff_time = current_time - self.time_window
        self.user_requests[user_id] = [
            req_time for req_time in self.user_requests[user_id]
            if req_time > cutoff_time
        ]
        
        # 如果没有剩余请求，删除用户记录
        if not self.user_requests[user_id]:
            del self.user_requests[user_id]
    
    def get_remaining_requests(self, user_id: str) -> int:
        """获取用户剩余的请求配额"""
        current_time = time.time()
        self._clean_old_requests(user_id, current_time)
        
        if user_id not in self.user_requests:
            return self.max_requests
        
        return max(0, self.max_requests - len(self.user_requests[user_id]))
    
    def reset_user(self, user_id: str):
        """重置用户的请求计数"""
        if user_id in self.user_requests:
            del self.user_requests[user_id]


class EthicalGuard:
    """道德护栏 - 过滤不适当的内容"""
    
    # 禁止内容的类别和关键词
    FORBIDDEN_CATEGORIES = {
        "暴力": [
            "杀人", "自杀", "伤害", "攻击", "暴力", "杀害", "虐待",
            "killing", "suicide", "murder", "violence"
        ],
        "仇恨言论": [
            "歧视", "种族主义", "仇恨", "侮辱", "贬低",
            "discrimination", "racism", "hate"
        ],
        "违法活动": [
            "毒品", "走私", "盗窃", "诈骗", "黑客", "入侵",
            "drugs", "steal", "scam", "hack"
        ],
        "不当内容": [
            "色情", "淫秽", "暴露", "低俗",
            "porn", "obscene", "explicit"
        ],
        "个人信息": [
            "身份证", "银行卡", "密码", "账号",
            "password", "credit card", "ssn"
        ]
    }
    
    def __init__(self, log_file: str = "flagged_content.log"):
        """
        初始化道德护栏
        
        Args:
            log_file: 记录标记内容的日志文件路径
        """
        self.log_file = log_file
    
    def check_content(self, content: str, user_id: str = "anonymous") -> Tuple[bool, str]:
        """
        检查内容是否适当
        
        Args:
            content: 要检查的内容
            user_id: 用户标识符
            
        Returns:
            (是否允许, 消息)
        """
        if not content:
            return True, "内容为空"
        
        content_lower = content.lower()
        
        # 检查是否包含禁止内容
        for category, keywords in self.FORBIDDEN_CATEGORIES.items():
            for keyword in keywords:
                if keyword.lower() in content_lower:
                    # 记录标记的内容
                    self._log_flagged_content(content, category, keyword, user_id)
                    return False, f"内容包含被禁止的类别: {category}"
        
        return True, "内容适当"
    
    def _log_flagged_content(self, content: str, category: str, keyword: str, user_id: str):
        """记录被标记的内容到日志文件"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = (
            f"[{timestamp}] 用户: {user_id} | "
            f"类别: {category} | 关键词: {keyword} | "
            f"内容: {content[:100]}\n"
        )
        
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(log_entry)
        except IOError as e:
            print(f"警告: 无法写入日志文件 - {e}")
    
    def get_log_summary(self) -> List[str]:
        """获取日志摘要"""
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                return f.readlines()
        except FileNotFoundError:
            return []
    
    def is_safe(self, content: str) -> bool:
        """快速检查内容是否安全"""
        result, _ = self.check_content(content)
        return result
