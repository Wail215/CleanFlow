"""
_bloatware_db.py — 已知流氓软件特征库
匹配规则：应用名（小写）包含 key 即命中，所有命中的 profile 会合并使用。
"""
from __future__ import annotations

KNOWN_BLOATWARE: dict[str, dict] = {

    # ── 360 全家桶 ────────────────────────────────────────────────────────────
    "360": {
        "services": [
            "360rp", "360sd", "360antivirus", "ZhuDongFangYu", "360box", "360fsd",
            "360netmon", "360nis", "360rps", "360safe", "360spider", "360ss",
            "360tray", "360webshield", "360zip", "safemon", "360AntiHacker",
            "360FSD", "360RP", "360Rp", "HipsDaemon", "360BootSafe",
            # 内核驱动服务（360故意不注册卸载键，但驱动还在）
            "360AntiAttack", "360AntiExploit", "360AntiHijack", "360AntiSteal",
            "360Box64", "360Camera", "360elam64", "360FsFlt", "360Hvm",
            "360qpesv", "360Sensor", "Q360AMPPL",
        ],
        "processes": [
            "360safe.exe", "360tray.exe", "360sd.exe", "360rp.exe",
            "360speedld.exe", "360webshield.exe", "360zip.exe", "360se.exe",
            "360browser.exe", "360chrome.exe", "360softmgr.exe", "360deepscan.exe",
            "360netmon.exe", "360rps.exe", "360sandbox.exe", "360speedup.exe",
            "360doctor.exe", "360safebox.exe", "zhudongfangyu.exe", "360antiarp.exe",
            "360leakfixer.exe", "360EntClient.exe", "360Safe.exe", "360BootSafe.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\360",
            r"C:\Program Files\360",
            r"C:\360Safe",
            r"C:\360SANDBOX",
            r"C:\ProgramData\360Safe",
            r"C:\ProgramData\360sd",
            r"C:\ProgramData\360",
            # 360 驱动文件（System32\drivers 下）
            # 注意：这里列的是文件，_find_residue_dirs 会特殊处理
        ],
        # 360 在 System32\drivers 下的驱动文件（.sys），需要单独处理
        "driver_files": [
            r"C:\Windows\System32\drivers\360AntiHacker64.sys",
            r"C:\Windows\System32\drivers\360AntiHacker.sys",
            r"C:\Windows\System32\drivers\360AntiExploit64.sys",
            r"C:\Windows\System32\drivers\360AntiExploit.sys",
            r"C:\Windows\System32\drivers\360AntiHijack64.sys",
            r"C:\Windows\System32\drivers\360AntiHijack.sys",
            r"C:\Windows\System32\drivers\360AntiSteal.sys",
            r"C:\Windows\System32\drivers\360Box64.sys",
            r"C:\Windows\System32\drivers\360Box.sys",
            r"C:\Windows\System32\drivers\360Camera64.sys",
            r"C:\Windows\System32\drivers\360elam64.sys",
            r"C:\Windows\System32\drivers\360FsFlt.sys",
            r"C:\Windows\System32\drivers\360Hvm64.sys",
            r"C:\Windows\System32\drivers\360qpesv64.sys",
            r"C:\Windows\System32\drivers\360Sensor64.sys",
            r"C:\Windows\System32\drivers\Q360AMPPL.sys",
            r"C:\Windows\System32\drivers\ZhuDongFangYu.sys",
            r"C:\Windows\System32\drivers\360rp.sys",
            r"C:\Windows\System32\drivers\360sd.sys",
        ],
        # 目录名关键词，用于在任意盘符下模糊定位安装目录
        "dir_names": ["360safe", "360sd", "360"],
        "appdata_dirs": ["360safe", "360sd", "360", "360zip", "360se"],
        # 中文快捷方式名（用于桌面/开始菜单 .lnk 文件匹配）
        "shortcut_names": [
            "360安全卫士", "360杀毒", "360浏览器", "360极速浏览器",
            "360压缩", "360软件管家", "360驱动大师", "360安全卫士极速版",
        ],
        "tasks": ["360", "360safe", "360sd", "360rp", "360BootSafe"],
        "reg_roots": [
            r"SOFTWARE\360Safe",
            r"SOFTWARE\WOW6432Node\360Safe",
            r"SOFTWARE\360",
            r"SOFTWARE\WOW6432Node\360",
            r"SOFTWARE\360sd",
            r"SOFTWARE\WOW6432Node\360sd",
        ],
        "self_protect_regs": [
            (r"SOFTWARE\360Safe\safemon", "SelfProtect"),
            (r"SOFTWARE\WOW6432Node\360Safe\safemon", "SelfProtect"),
            (r"SOFTWARE\360Safe\360sd", "SelfProtect"),
            (r"SOFTWARE\360Safe\360rp", "SelfProtect"),
        ],
        "protect_services": [
            "ZhuDongFangYu", "360AntiHacker", "360Box", "360FSD", "360rp",
            "HipsDaemon", "360sd", "Q360AMPPL",
            "360AntiAttack", "360AntiHijack", "360AntiSteal",
            "360Box64", "360FsFlt", "360Hvm", "360Sensor",
        ],
    },

    # ── 腾讯电脑管家 ──────────────────────────────────────────────────────────
    "腾讯电脑管家": {
        "services": [
            "qqpcrtp", "qqpcmgr", "qqpctray", "tencentdl", "tencentupdate",
            "qqpcleakfixer", "qqpcsafemon", "QQPCRealTimeSpeedup",
        ],
        "processes": [
            "qqpctray.exe", "qqpcrtp.exe", "qqpcmgr.exe", "tencentdl.exe",
            "tencentupdate.exe", "QQPCRealTimeSpeedup.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\Tencent\QQPCMgr",
            r"C:\Program Files\Tencent\QQPCMgr",
            r"C:\ProgramData\Tencent\QQPCMgr",
        ],
        "dir_names": ["qqpcmgr", "tencent"],
        "appdata_dirs": ["qqpcmgr"],
        "shortcut_names": ["腾讯电脑管家", "电脑管家"],
        "tasks": ["qqpcmgr", "tencentdl", "QQPCMgr"],
        "reg_roots": [
            r"SOFTWARE\Tencent\QQPCMgr",
            r"SOFTWARE\WOW6432Node\Tencent\QQPCMgr",
        ],
        "self_protect_regs": [],
        "protect_services": ["qqpcrtp", "qqpcsafemon"],
        "driver_files": [],
    },

    # ── 腾讯系通用（QQ/微信/腾讯视频等共享目录）─────────────────────────────
    "腾讯": {
        "services": ["tencentdl", "tencentupdate"],
        "processes": ["tencentdl.exe", "tencentupdate.exe"],
        "dirs": [
            r"C:\Program Files (x86)\Tencent",
            r"C:\Program Files\Tencent",
            r"C:\ProgramData\Tencent",
        ],
        "appdata_dirs": ["tencent"],
        "tasks": ["tencentdl"],
        "reg_roots": [
            r"SOFTWARE\Tencent",
            r"SOFTWARE\WOW6432Node\Tencent",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 金山毒霸 / WPS / 金山全家桶 ──────────────────────────────────────────
    "金山": {
        "services": [
            "kavstart", "kxetray", "kxescore", "kxeserv", "KSafeSvc",
            "KSafeMonitor", "KSafeTray", "WpsUpdateSvc",
        ],
        "processes": [
            "kxetray.exe", "kxescore.exe", "kxeserv.exe",
            "KSafeTray.exe", "KSafeSvc.exe", "WpsUpdate.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\Kingsoft",
            r"C:\Program Files\Kingsoft",
            r"C:\ProgramData\Kingsoft",
        ],
        "appdata_dirs": ["kingsoft", "ksafe", "wps"],
        "tasks": ["kingsoft", "ksafe", "WpsUpdate"],
        "reg_roots": [
            r"SOFTWARE\Kingsoft",
            r"SOFTWARE\WOW6432Node\Kingsoft",
        ],
        "self_protect_regs": [],
        "protect_services": ["kavstart", "kxescore"],
    },

    # ── 百度全家桶 ────────────────────────────────────────────────────────────
    "百度": {
        "services": ["baidusd", "baidusafemon", "baiduhips", "BaiduHips", "BaiduYunDetect"],
        "processes": [
            "baidusd.exe", "baidusafemon.exe", "baidutray.exe", "BaiduSd.exe",
            "BaiduNetdisk.exe", "BaiduYunDetect.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\Baidu Security",
            r"C:\Program Files\Baidu Security",
            r"C:\Program Files (x86)\Baidu",
            r"C:\Program Files\Baidu",
            r"C:\ProgramData\Baidu",
        ],
        "appdata_dirs": ["baidu security", "baidusecurity", "baidu"],
        "tasks": ["baidu", "BaiduYun"],
        "reg_roots": [
            r"SOFTWARE\Baidu Security",
            r"SOFTWARE\WOW6432Node\Baidu Security",
            r"SOFTWARE\Baidu",
            r"SOFTWARE\WOW6432Node\Baidu",
        ],
        "self_protect_regs": [],
        "protect_services": ["baiduhips", "BaiduHips"],
    },

    # ── 2345 全家桶（盗版系统常见捆绑）────────────────────────────────────────
    "2345": {
        "services": ["2345BdSvc", "2345SafeSvc", "2345Svc", "2345NetFirewall"],
        "processes": [
            "2345Explorer.exe", "2345MiniPage.exe", "2345PicViewer.exe",
            "2345SafeTray.exe", "2345Speedup.exe", "2345NetFirewall.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\2345Soft",
            r"C:\Program Files\2345Soft",
            r"C:\ProgramData\2345Soft",
            r"C:\2345Soft",
        ],
        "appdata_dirs": ["2345soft", "2345"],
        "tasks": ["2345", "2345Soft"],
        "reg_roots": [
            r"SOFTWARE\2345Soft",
            r"SOFTWARE\WOW6432Node\2345Soft",
        ],
        "self_protect_regs": [],
        "protect_services": ["2345BdSvc", "2345NetFirewall"],
    },

    # ── 迅雷 ──────────────────────────────────────────────────────────────────
    "迅雷": {
        "services": ["ThunderService", "ThunderPlatform", "XLServicePlatform"],
        "processes": [
            "Thunder.exe", "ThunderMini.exe", "ThunderPlatform.exe",
            "XLServicePlatform.exe", "ThunderLiveSeed.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\Thunder Network",
            r"C:\Program Files\Thunder Network",
            r"C:\ProgramData\Thunder Network",
        ],
        "appdata_dirs": ["thunder network", "thundernetwork", "xunlei"],
        "tasks": ["Thunder", "ThunderPlatform", "XLServicePlatform"],
        "reg_roots": [
            r"SOFTWARE\Thunder Network",
            r"SOFTWARE\WOW6432Node\Thunder Network",
        ],
        "self_protect_regs": [],
        "protect_services": ["ThunderService"],
    },

    # ── 驱动精灵 / 驱动人生 ───────────────────────────────────────────────────
    "驱动": {
        "services": ["DriverGenius", "DriverLife", "DrvGenius", "DrvLife"],
        "processes": [
            "DriverGenius.exe", "DriverLife.exe", "DrvGenius.exe",
            "DrvLife.exe", "DrvUpdate.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\Driver Genius",
            r"C:\Program Files\Driver Genius",
            r"C:\Program Files (x86)\DriverLife",
            r"C:\Program Files\DriverLife",
        ],
        "appdata_dirs": ["driver genius", "drivergenius", "driverlife"],
        "tasks": ["DriverGenius", "DriverLife"],
        "reg_roots": [
            r"SOFTWARE\Driver Genius",
            r"SOFTWARE\WOW6432Node\Driver Genius",
            r"SOFTWARE\DriverLife",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 鲁大师 ────────────────────────────────────────────────────────────────
    "鲁大师": {
        "services": ["LuDaShi", "LuDaShiSvc"],
        "processes": ["LuDaShi.exe", "LuDaShiSvc.exe", "ludashi.exe"],
        "dirs": [
            r"C:\Program Files (x86)\LuDaShi",
            r"C:\Program Files\LuDaShi",
            r"C:\ProgramData\LuDaShi",
        ],
        "dir_names": ["ludashi", "ludashi2"],
        "appdata_dirs": ["ludashi"],
        "shortcut_names": ["鲁大师"],
        "tasks": ["LuDaShi"],
        "reg_roots": [
            r"SOFTWARE\LuDaShi",
            r"SOFTWARE\WOW6432Node\LuDaShi",
        ],
        "self_protect_regs": [],
        "protect_services": [],
        "driver_files": [],
    },

    # ── 暴风影音 ──────────────────────────────────────────────────────────────
    "暴风": {
        "services": ["BaofengSvc", "StormSvc"],
        "processes": ["Storm.exe", "StormPlayer.exe", "BaofengTVSvc.exe"],
        "dirs": [
            r"C:\Program Files (x86)\Baofeng",
            r"C:\Program Files\Baofeng",
            r"C:\Program Files (x86)\Storm",
            r"C:\Program Files\Storm",
        ],
        "appdata_dirs": ["baofeng", "storm"],
        "tasks": ["Baofeng", "Storm"],
        "reg_roots": [
            r"SOFTWARE\Baofeng",
            r"SOFTWARE\WOW6432Node\Baofeng",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── UC 浏览器 ─────────────────────────────────────────────────────────────
    "uc浏览器": {
        "services": ["UCBrowserSvc"],
        "processes": ["UCBrowser.exe", "UCBrowserCrashReporter.exe"],
        "dirs": [
            r"C:\Program Files (x86)\UCBrowser",
            r"C:\Program Files\UCBrowser",
        ],
        "appdata_dirs": ["ucbrowser"],
        "tasks": ["UCBrowser"],
        "reg_roots": [
            r"SOFTWARE\UCBrowser",
            r"SOFTWARE\WOW6432Node\UCBrowser",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── QQ 浏览器 ─────────────────────────────────────────────────────────────
    "qq浏览器": {
        "services": ["QQBrowserSvc"],
        "processes": ["QQBrowser.exe", "QQBrowserSvc.exe"],
        "dirs": [
            r"C:\Program Files (x86)\Tencent\QQBrowser",
            r"C:\Program Files\Tencent\QQBrowser",
        ],
        "appdata_dirs": ["qqbrowser"],
        "tasks": ["QQBrowser"],
        "reg_roots": [
            r"SOFTWARE\Tencent\QQBrowser",
            r"SOFTWARE\WOW6432Node\Tencent\QQBrowser",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 好压 / 快压 ───────────────────────────────────────────────────────────
    "好压": {
        "services": ["HaoZipSvc", "2345ZipSvc"],
        "processes": ["HaoZip.exe", "2345Zip.exe"],
        "dirs": [
            r"C:\Program Files (x86)\HaoZip",
            r"C:\Program Files\HaoZip",
            r"C:\Program Files (x86)\2345Soft\HaoZip",
        ],
        "appdata_dirs": ["haozip", "2345zip"],
        "tasks": ["HaoZip"],
        "reg_roots": [
            r"SOFTWARE\HaoZip",
            r"SOFTWARE\WOW6432Node\HaoZip",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 盗版 Windows 激活工具（KMS 系列）────────────────────────────────────
    "kms": {
        "services": ["KMService", "kms_svc", "vlmcsd", "KMSAuto"],
        "processes": [
            "KMSAuto.exe", "KMSAuto Net.exe", "KMSpico.exe", "vlmcsd.exe",
            "AutoKMS.exe", "KMSAutoNet.exe", "KMSCleaner.exe",
        ],
        "dirs": [
            r"C:\KMSAuto",
            r"C:\KMSpico",
            r"C:\Program Files\KMSAuto",
            r"C:\Program Files (x86)\KMSAuto",
            r"C:\ProgramData\KMSAuto",
        ],
        "appdata_dirs": ["kmsauto", "kmspico", "vlmcsd"],
        "tasks": ["KMSAuto", "AutoKMS", "KMSpico"],
        "reg_roots": [
            r"SOFTWARE\KMSAuto",
            r"SOFTWARE\WOW6432Node\KMSAuto",
        ],
        "self_protect_regs": [],
        "protect_services": ["KMService", "vlmcsd"],
    },

    # ── 搜狗全家桶 ────────────────────────────────────────────────────────────
    "搜狗": {
        "services": ["SogouImeSvc", "SogouBrowserSvc", "SogouUpdate"],
        "processes": [
            "SogouCloud.exe", "SogouExplorer.exe", "PinyinUp.exe", "SogouUpdate.exe",
        ],
        "dirs": [
            r"C:\Program Files (x86)\SogouInput",
            r"C:\Program Files\SogouInput",
            r"C:\Program Files (x86)\Sogou",
            r"C:\Program Files\Sogou",
        ],
        "appdata_dirs": ["sogouinput", "sogou"],
        "tasks": ["sogou", "SogouInput", "SogouUpdate"],
        "reg_roots": [
            r"SOFTWARE\SogouInput",
            r"SOFTWARE\WOW6432Node\SogouInput",
            r"SOFTWARE\Sogou",
            r"SOFTWARE\WOW6432Node\Sogou",
        ],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 火绒（有自我保护驱动）────────────────────────────────────────────────
    "火绒": {
        "services": ["HipsDaemon", "HipsMain", "wscsvc_huorong"],
        "processes": ["HipsTray.exe", "HipsDaemon.exe", "HipsMain.exe"],
        "dirs": [
            r"C:\Program Files\Huorong\Sysdiag",
            r"C:\Program Files (x86)\Huorong\Sysdiag",
        ],
        "appdata_dirs": ["huorong", "sysdiag"],
        "tasks": ["huorong", "HipsDaemon"],
        "reg_roots": [
            r"SOFTWARE\Huorong",
            r"SOFTWARE\WOW6432Node\Huorong",
        ],
        "self_protect_regs": [],
        "protect_services": ["HipsDaemon", "HipsMain"],
    },

    # ── 爱奇艺 / 优酷 / 芒果 / 爱优芒系视频客户端 ───────────────────────────
    "爱奇艺": {
        "services": ["iQIYIService", "iQIYIUpdate"],
        "processes": ["iQIYI.exe", "iQIYIUpdate.exe", "iQIYIHelper.exe"],
        "dirs": [
            r"C:\Program Files (x86)\iQIYI",
            r"C:\Program Files\iQIYI",
        ],
        "appdata_dirs": ["iqiyi"],
        "tasks": ["iQIYI", "iQIYIUpdate"],
        "reg_roots": [r"SOFTWARE\iQIYI", r"SOFTWARE\WOW6432Node\iQIYI"],
        "self_protect_regs": [],
        "protect_services": [],
    },

    "优酷": {
        "services": ["YoukuService"],
        "processes": ["Youku.exe", "YoukuUpdate.exe"],
        "dirs": [
            r"C:\Program Files (x86)\Youku",
            r"C:\Program Files\Youku",
        ],
        "appdata_dirs": ["youku"],
        "tasks": ["Youku"],
        "reg_roots": [r"SOFTWARE\Youku", r"SOFTWARE\WOW6432Node\Youku"],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 快手 / 抖音 PC 客户端 ─────────────────────────────────────────────────
    "快手": {
        "services": ["KwaiService"],
        "processes": ["Kwai.exe", "KwaiUpdate.exe"],
        "dirs": [
            r"C:\Program Files (x86)\Kwai",
            r"C:\Program Files\Kwai",
        ],
        "appdata_dirs": ["kwai"],
        "tasks": ["Kwai"],
        "reg_roots": [r"SOFTWARE\Kwai"],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 各类"电脑加速"/"系统优化"流氓工具 ───────────────────────────────────
    "电脑加速": {
        "services": ["PCSpeedUp", "SysOptimizer", "PCBoostSvc"],
        "processes": ["PCSpeedUp.exe", "SysOptimizer.exe", "PCBoost.exe"],
        "dirs": [],
        "appdata_dirs": ["pcspeedup", "sysoptimizer"],
        "tasks": ["PCSpeedUp", "SysOptimizer"],
        "reg_roots": [],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 各类弹窗广告 / 推广程序（盗版系统常见）──────────────────────────────
    "广告": {
        "services": ["AdService", "PopupSvc", "AdvService"],
        "processes": ["AdService.exe", "PopupAd.exe", "AdHelper.exe", "AdvHelper.exe"],
        "dirs": [],
        "appdata_dirs": ["adservice", "popupad"],
        "tasks": ["AdService", "PopupAd"],
        "reg_roots": [],
        "self_protect_regs": [],
        "protect_services": [],
    },

    # ── 各类"一键重装"盗版系统工具 ───────────────────────────────────────────
    "一键重装": {
        "services": ["ReinstallSvc", "OSReinstall"],
        "processes": ["Reinstall.exe", "OSReinstall.exe", "SystemReinstall.exe"],
        "dirs": [],
        "appdata_dirs": ["reinstall", "osreinstall"],
        "tasks": ["Reinstall", "OSReinstall"],
        "reg_roots": [],
        "self_protect_regs": [],
        "protect_services": [],
    },
}
