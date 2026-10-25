"""Risk classification and audit redaction for NEXO Remote shell input."""
import hashlib
import re

# Deliberately conservative.  The terminal remains general purpose, but
# commands that can materially change host security/system state require a
# one-use owner approval before they are forwarded to the foreground agent.
_DESTRUCTIVE = (
    r"(?i)(?:^|[;&|]\s*)(?:sudo\s+)?rm\b[^\n]*(?:-rf|-fr|--recursive)",
    r"(?i)(?:^|[;&|]\s*)(?:mkfs|fdisk|parted|diskpart)\b",
    r"(?i)\bdd\b[^\n]*\bof\s*=\s*/dev/",
    r"(?i)(?:^|[;&|]\s*)(?:shutdown|reboot|poweroff|halt|Stop-Computer|Restart-Computer)\b",
    r"(?i)\bdocker\s+(?:system\s+prune|volume\s+rm|rm\s+-f)\b",
    r"(?i)\bdocker\s+compose\b[^\n]*\bdown\b[^\n]*(?:-v|--volumes)",
    r"(?i)\bgit\s+(?:(?:-C|--git-dir|--work-tree)\s+(?:\x22[^\x22]+\x22|\x27[^\x27]+\x27|\S+)\s+){0,3}(?:reset\s+--hard|clean\s+-[a-z]*f|push\b[^\n]*--force|branch\s+-D)\b",
    r"(?i)(?:^|[;&|]\s*)(?:Remove-Item|del|erase|rmdir|rd)\b[^\n]*(?:-Recurse|-Force|/s|/q)",
    r"(?i)(?<![\w-])(?:rm|Remove-Item|del|erase|rmdir|rd)\b",
)

_CRITICAL = (
    r"(?i)(?:^|[;&|]\s*)(?:sudo|su|passwd|visudo|useradd|usermod|userdel|groupadd|groupdel)\b",
    r"(?i)(?:^|[;&|]\s*)(?:chmod|chown|chgrp|setfacl|takeown|icacls)\b",
    r"(?i)(?:^|[;&|]\s*)(?:iptables|nft|ufw|firewall-cmd|netsh)\b",
    r"(?i)\bsystemctl\s+(?:start|stop|restart|enable|disable|mask|unmask)\b",
    # Starting a long-lived development HTTP service needs one-use owner approval.
    r"(?i)\bmanage\.py\s+runserver\b",
    r"(?i)(?:^|[;&|]\s*)Start-Process\b",
    r"(?i)\bdocker\s+(?:stop|restart|kill|rm|rmi|network\s+rm|compose\s+down)\b",
    # Compose up changes running services and must never bypass one-use approval.
    r"(?i)\b(?:docker|podman)\s+compose\b[^\n]*\b(?:up|create|start|stop|restart|run|build|pull|push)\b",
    r"(?i)\bdocker\s+(?:tag|image\s+tag)\b",
    r"(?i)\bgit\s+(?:(?:-C|--git-dir|--work-tree)\s+(?:\x22[^\x22]+\x22|\x27[^\x27]+\x27|\S+)\s+){0,3}(?:push|rebase|merge|cherry-pick|commit|tag\s+-d)\b",
    r"(?i)(?:^|[;&|]\s*)(?:reg|sc|runas|bcdedit|Set-LocalUser|New-LocalUser|Remove-LocalUser)\b",
    r"(?i)\b(?:Stop-Service|Restart-Service|Set-Service|New-Service|Remove-Service|Set-ExecutionPolicy|Set-NetFirewallProfile|New-NetFirewallRule|Remove-NetFirewallRule|Enable-NetFirewallRule|Disable-NetFirewallRule)\b",
    r"(?i)(?:^|[;&|]\s*)(?:mount|umount)\b",
)

_SECRET_PATTERNS = (
    # Mask bearer material before the generic Authorization rule; otherwise
    # "Authorization: Bearer TOKEN" would hide only the word Bearer.
    re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/-]{8,})"),
    re.compile(r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key|authorization)\b\s*[:=]\s*)([^\s;&|]+)"),
    re.compile(r"(?i)(--(?:password|token|secret|api[_-]?key)(?:=|\s+))([^\s;&|]+)"),
)


def redact(text):
    if not isinstance(text, str):
        return ""
    value=text
    for pattern in _SECRET_PATTERNS:
        value=pattern.sub(lambda m:m.group(1)+"<redacted>",value)
    # Avoid turning the audit DB into a second data store for pasted blobs.
    value=value.replace("\x00","")
    return value[:2000]


def classify(text):
    if not isinstance(text,str) or not text:
        raise ValueError("Terminal input vazio ou inválido")
    encoded=text.encode("utf-8")
    if len(encoded)>16384:
        raise ValueError("Terminal input excede 16 KB")
    digest=hashlib.sha256(encoded).hexdigest()
    for pattern in _DESTRUCTIVE:
        if re.search(pattern,text):
            return {"risk":"destructive","command_sha256":digest,
                    "redacted":redact(text)}
    for pattern in _CRITICAL:
        if re.search(pattern,text):
            return {"risk":"critical","command_sha256":digest,
                    "redacted":redact(text)}
    return {"risk":"normal","command_sha256":digest,"redacted":redact(text)}


def approval_task_id(device_id,instance_id,session_id,command_sha256):
    raw="|".join((str(device_id),str(instance_id),str(session_id),str(command_sha256)))
    return "term-"+hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
