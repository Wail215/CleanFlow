# CleanFlow

CleanFlow 是一个 Windows 10/11 清理工具。它把临时文件清理、磁盘占用分析、应用卸载和启动项管理放在一个界面里。

所有扫描和清理都在本机完成。程序先列出找到的内容，用户确认后才会删除；风险较高的项目默认只显示，不自动清理。

## Screenshots

Windows 桌面版实机截图：

![常规清理](docs/screenshots/cleanup.png)

![深度清理](docs/screenshots/deep-clean.png)

![磁盘空间分析](docs/screenshots/space.png)

## Features

- 目录扫描：限制扫描范围，不跟随目录联接和重解析点。
- 缓存识别：支持 Windows 临时文件、浏览器缓存、缩略图、崩溃报告、日志和部分常见应用缓存。
- 清理规则：每项规则分别定义路径、匹配条件、风险级别和删除方式。
- 路径保护：不会把系统目录、用户目录或应用安装目录当作普通缓存目录整棵删除。
- 清理前预览：显示项目、文件数量和估算空间，勾选后再执行。
- 深度清理：检查浏览器深层缓存、使用痕迹、残留项、空目录和失效快捷方式。
- 空间分析：查看目录占用、大文件和重复文件候选项。
- 应用管理：读取 Windows 卸载信息，支持普通卸载及带风险提示的残留扫描。
- 安全擦除：对用户明确选择的文件执行覆盖删除。
- 多语言界面：简体中文、English、日本語。

## Safety

CleanFlow 对不确定的路径默认不删除。

- 常规扫描默认排除高风险、实验性和必须显式选择的清理项。
- 不把磁盘根目录、Windows、Program Files、ProgramData 或完整用户目录作为通用递归删除目标。
- 不默认删除 Documents、Desktop、Downloads 中的普通文件；安装包检查仅使用受限深度和扩展名规则，并要求用户确认。
- 不跟随符号链接、目录联接和其他重解析点进入未知位置。
- 清理阶段优先使用扫描阶段生成的文件清单，减少扫描结果与实际删除对象不一致的风险。
- 卸载、强力移除、注册表处理和安全擦除均与普通缓存清理分开，并显示额外风险提示。
- 文件被占用、权限不足或路径校验失败时会跳过并记录错误，不通过放宽保护规则强行删除。

第三方软件可能随版本更新改变缓存位置。重要数据请自行备份，第一次使用时建议检查每一项扫描结果。

## Performance

当前版本使用 `os.scandir()`、受限并发和按目标拆分的扫描策略，避免把所有文件一次性载入内存。文件数量上限主要取决于磁盘速度、目录结构、权限错误数量和可用内存，而不是一个固定的“多少万文件”限制。

已使用仓库中的可复现脚本，在 Windows 10.0.26200（Python 报告值）、Python 3.10.11、C: 盘测试目录中实测 300,000 个文件：

| 扫描轮次 | 用时 | 吞吐量 | 文件计数 |
| --- | ---: | ---: | ---: |
| 第 1 次（冷扫描） | 0.3454 秒 | 868,465 文件/秒 | 300,000 |
| 第 2 次 | 0.2722 秒 | 1,102,034 文件/秒 | 300,000 |
| 第 3 次 | 0.2673 秒 | 1,122,543 文件/秒 | 300,000 |

测试调用空间分析功能实际使用的 `core.disk._scan_dir_native()`。测试集为 300 个目录，每个目录 1,000 个 20-byte 文件；三次均准确返回 300,000。数据集创建耗时 104.03 秒，测试完成后已自动删除。该结果说明原生空间扫描可处理 300,000+ 文件，不代表缓存识别、重复文件哈希或机械硬盘也会达到相同吞吐量。

复现命令：

```powershell
.venv\Scripts\python.exe -m benchmarks.benchmark_scan `
  --directories 300 --files-per-directory 1000 --runs 3
```

## Tech Stack

- Python 3.10+
- `os.scandir()` / `os.walk()` 与 Python 标准库文件系统能力
- Windows Registry、Shell、进程、服务和文件系统 API
- `psutil`
- `pywebview` 桌面壳
- React 18、TypeScript、Vite、Tailwind CSS
- PyInstaller 与 Inno Setup

## Installation / Run

环境要求：Windows 10/11、Python 3.10+、Node.js 18+。

```powershell
git clone https://github.com/Wail215/CleanFlow.git
cd CleanFlow

python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

cd frontend
npm install
npm run build
cd ..

python app.py
```

也可以在项目目录双击 `quick_start.bat`。需要访问系统级缓存时，请以管理员身份启动；普通扫描和用户缓存清理不应强制要求管理员权限。

前端开发模式：

```powershell
cd frontend
npm run dev
```

桌面壳开发模式：

```powershell
python app.py --dev
```

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q -W error -p no:cacheprovider
.venv\Scripts\python.exe check_security.py

cd frontend
npm run lint
npm run build
```

## Build

```powershell
cd frontend
npm run build
cd ..
pyinstaller --clean CleanFlow.spec
```

`CleanFlow.iss` 可用于生成 Inno Setup 安装包。

## Privacy

CleanFlow 不需要 API Key，不上传扫描结果，也不依赖远程账户。运行日志位于本机，并已从 Git 跟踪中排除。提交 issue 时请先检查日志和截图，避免包含用户名、绝对路径或其他个人信息。

## Contributing

欢迎提交 issue 和 pull request。新增清理规则时，请说明路径来源、可能影响、预览方式和保护条件，并补充测试。不要提交真实用户目录、缓存样本、密钥或构建产物。

## License

[MIT License](LICENSE)
