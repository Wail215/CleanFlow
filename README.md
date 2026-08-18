# CleanFlow

CleanFlow 是一个面向 Windows 10/11 的开源本地清理与应用管理工具。它解决的是 Windows 自带清理入口分散、缓存位置难找、卸载残留不透明，以及清理工具容易把“可扫描”和“可安全删除”混为一谈的问题。

扫描、预览和清理均在本机完成，不依赖云端服务。CleanFlow 会先展示扫描结果，再由用户选择清理项目；高风险目标默认不参与常规清理。

## Screenshots

真实运行截图，采集自 Windows 桌面版本：

![常规清理](docs/screenshots/cleanup.png)

![深度清理](docs/screenshots/deep-clean.png)

![磁盘空间分析](docs/screenshots/space.png)

## Features

- 安全目录扫描：使用受控扫描根目录，不跟随目录联接和重解析点，避免跨出预期路径。
- 缓存识别：识别 Windows 临时文件、浏览器缓存、缩略图、崩溃报告、日志和常见应用缓存。
- 清理规则：每个目标拥有独立路径、匹配规则、风险级别和清理策略；扫描清单与实际删除保持同一口径。
- 风险路径保护：系统目录、用户文档、桌面、下载目录和应用安装目录不会因为宽泛规则被直接递归删除。
- 清理前预览：先展示项目、文件数量与估算空间，再执行用户明确选择的目标。
- 深度清理：检查浏览器深层缓存、使用痕迹、残留项、空目录和失效快捷方式。
- 空间分析：查看目录占用、大文件和重复文件候选项。
- 应用管理：读取 Windows 卸载信息，支持普通卸载及带风险提示的残留扫描。
- 安全擦除：对用户明确选择的文件执行覆盖删除。
- 多语言界面：简体中文、English、日本語。

## Safety

CleanFlow 的默认原则是“宁可少清理，也不猜测删除”。

- 常规扫描默认排除高风险、实验性和必须显式选择的清理项。
- 不把磁盘根目录、Windows、Program Files、ProgramData 或完整用户目录作为通用递归删除目标。
- 不默认删除 Documents、Desktop、Downloads 中的普通文件；安装包检查仅使用受限深度和扩展名规则，并要求用户确认。
- 不跟随符号链接、目录联接和其他重解析点进入未知位置。
- 清理阶段优先使用扫描阶段生成的文件清单，减少扫描结果与实际删除对象不一致的风险。
- 卸载、强力移除、注册表处理和安全擦除均与普通缓存清理分开，并显示额外风险提示。
- 文件被占用、权限不足或路径校验失败时会跳过并记录错误，不通过放宽保护规则强行删除。

即使有这些保护，清理工具仍可能受到第三方软件目录变化的影响。重要数据应保留备份，首次使用建议逐项检查扫描结果。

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
git clone https://github.com/CleanFlow-app/CleanFlow.git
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

欢迎提交 issue 和 pull request。涉及新清理规则时，请同时提供：目标路径来源、风险分析、预览行为、路径保护以及测试用例。不要提交真实用户目录、缓存样本、密钥或构建产物。

## License

[MIT License](LICENSE)
