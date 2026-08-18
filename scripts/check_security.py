#!/usr/bin/env python3
"""
CleanFlow 安全检查脚本
检查配置文件、密钥和潜在的安全问题
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _configure_console():
    """Keep diagnostics printable on legacy Windows code pages."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(errors="replace")


def check_config_files():
    """检查配置文件是否正确设置"""
    issues = []
    
    # 检查 .gitignore 是否包含敏感文件
    gitignore = Path(".gitignore")
    if gitignore.exists():
        content = gitignore.read_text()
        if "config.py" not in content:
            issues.append("⚠️  .gitignore 未排除 config.py")
        if ".env" not in content:
            issues.append("⚠️  .gitignore 未排除 .env")
    else:
        issues.append("❌ .gitignore 不存在")
    
    return issues


def check_git_history():
    """检查 git 历史是否泄露敏感信息"""
    issues = []
    
    if not Path(".git").exists():
        return ["ℹ️  不是 git 仓库，跳过历史检查"]
    
    try:
        import subprocess
        
        # 检查 config.py 是否曾被提交
        result = subprocess.run(
            ["git", "log", "--all", "--", "config.py"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.stdout.strip():
            issues.append("🔴 config.py 曾被提交到 git 历史！建议使用 git filter-branch 清理")
        else:
            issues.append("✅ config.py 未在 git 历史中")
        
        # 检查 .env 是否曾被提交
        result = subprocess.run(
            ["git", "log", "--all", "--", ".env"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.stdout.strip():
            issues.append("🔴 .env 曾被提交到 git 历史！建议清理")
        else:
            issues.append("✅ .env 未在 git 历史中")
            
    except Exception as e:
        issues.append(f"⚠️  无法检查 git 历史: {e}")
    
    return issues


def check_dependencies():
    """检查依赖是否正确安装"""
    issues = []
    
    # 检查 Python 依赖
    try:
        import webview
        issues.append("✅ pywebview 已安装")
    except ImportError:
        issues.append("❌ pywebview 未安装，运行: pip install -r requirements.txt")
    
    try:
        import psutil
        issues.append("✅ psutil 已安装")
    except ImportError:
        issues.append("❌ psutil 未安装")
    
    # 检查前端构建
    frontend_dist = Path("frontend/dist/index.html")
    if frontend_dist.exists():
        issues.append("✅ 前端已构建")
    else:
        issues.append("⚠️  前端未构建，运行: cd frontend && npm run build")
    
    return issues


def check_permissions():
    """检查文件权限"""
    issues = []
    
    # 检查日志目录权限
    log_dir = Path("logs")
    if log_dir.exists():
        if os.access(log_dir, os.W_OK):
            issues.append("✅ 日志目录可写")
        else:
            issues.append("❌ 日志目录不可写")
    else:
        issues.append("ℹ️  日志目录不存在（首次运行时会自动创建）")
    
    return issues


def main():
    os.chdir(ROOT)
    _configure_console()
    print("=" * 60)
    print("CleanFlow 安全检查")
    print("=" * 60)
    print()
    
    all_issues = []
    
    print("📁 检查配置文件...")
    issues = check_config_files()
    all_issues.extend(issues)
    for issue in issues:
        print(f"  {issue}")
    print()
    
    print("📜 检查 Git 历史...")
    issues = check_git_history()
    all_issues.extend(issues)
    for issue in issues:
        print(f"  {issue}")
    print()
    
    print("📦 检查依赖...")
    issues = check_dependencies()
    all_issues.extend(issues)
    for issue in issues:
        print(f"  {issue}")
    print()
    
    print("🔒 检查权限...")
    issues = check_permissions()
    all_issues.extend(issues)
    for issue in issues:
        print(f"  {issue}")
    print()
    
    # 统计问题
    critical = sum(1 for i in all_issues if i.startswith("🔴") or i.startswith("❌"))
    warnings = sum(1 for i in all_issues if i.startswith("⚠️"))
    
    print("=" * 60)
    if critical > 0:
        print(f"❌ 发现 {critical} 个严重问题，{warnings} 个警告")
        print("请修复严重问题后再运行应用")
        sys.exit(1)
    elif warnings > 0:
        print(f"⚠️  发现 {warnings} 个警告，建议修复")
        sys.exit(0)
    else:
        print("✅ 所有检查通过！")
        sys.exit(0)


if __name__ == "__main__":
    main()
