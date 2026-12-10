# AI Video Workflow · 从创意到带配乐的 AI 视频

[English](./README_en.md)

同一个桌面窗口里写提示词、比较候选图片、把选中的图片变成视频，再加上配乐。适合研究多种生成服务怎么接起来，也适合看清最后一段视频是由哪些中间结果组成的。

公开桌面原型源码。图片、视频和音乐由外部服务生成，运行取决于相应的账号、接口权限和可用性。

[项目背景](#项目背景) · [界面截图](#界面与操作演示) · [操作说明](#按界面和流程使用) · [快速开始](#快速开始) · [联系作者](#联系作者)

## 项目背景

生成式视频通常依赖多个模型和供应商：一个模型负责理解创意，一个模型生成图片，另一个模型生成视频或音乐。手工在多个平台之间传递提示词和文件，会增加等待、版本管理和失败重试成本。

AI Video Workflow 将这些步骤组织为一条可视化流水线，并允许用户在关键阶段预览和选择结果。

## 适用人群

想把生成式图片、视频和音乐串成一次创作流程的内容创作者，也适合研究如何接入多个生成服务的开发者。

## 实际使用示例

输入一个场景，生成几张画面并选出一张。对选中的图片运行图生视频，再生成与氛围匹配的配乐。界面保留每一步的候选和预览供你选择。

## 界面与操作演示

<p align="center">
  <img src="./assets/cover_demo_video.gif" alt="生成示例：最终视频" width="600"/>
  <br>
  <em>端到端生成示例：从提示词到带配乐的最终视频（动图演示）。</em>
</p>

<p align="center">
  <img src="./assets/cover_software01.png" alt="软件主界面：提示词生成" width="800"/>
  <br>
  <em>软件主界面：提示词生成部分。</em>
</p>

<p align="center">
  <img src="./assets/cover_demo_picture.png" alt="生成示例：候选图像" width="390"/>
  <br>
  <em>生成示例：进入图生视频前的候选图像。</em>
</p>

<p align="center">
  <img src="./assets/cover_software02.png" alt="软件主界面：图像参数" width="800"/>
  <br>
  <em>软件主界面：图像参数部分。</em>
</p>

## 主要能力

- <strong>AI 提示词生成</strong>：内置基于豆包（Doubao）大模型的提示词生成器，提供多种预设主题与场景组合，一键产出整套图片、音乐提示词以及标题与标签草稿（发布前需人工确认）
- <strong>文生图</strong>：调用 LibLibAI 平台完成文生图任务，支持丰富的 Checkpoint、LoRA 模型与采样参数，可多次生成并对比候选结果
- <strong>图生视频</strong>：调用火山引擎即梦（Jimeng）I2V 模型，将选定的静态图片转换为平滑自然的动态视频
- <strong>文生音乐</strong>：接入即梦音乐模型，通过文本描述风格、情绪与乐器生成定制背景音乐
- <strong>异步任务编排</strong>：轮询各服务的异步任务状态、处理结果文件与失败边界，管理候选图片、视频和音频的多个版本
- <strong>媒体合成与人工选择点</strong>：使用 FFmpeg 将生成的视频与音乐合成为最终输出；提示词确认、图片选片、最终审核等关键节点均保留人工选择，界面支持在候选图片间前后翻页对比
- <strong>三阶段桌面界面</strong>：将创作过程分为"文生图 → 图生视频 → 文生音乐与合成"三个阶段，在 PyQt5 界面中集中配置参数、实时预览媒体、管理任务状态，并可一键重置流程

## 按界面和流程使用

### 准备提示词

先描述场景、镜头和想要的氛围。提示词面板生成可编辑文本，选出适合图片、视频和音乐的描述，再分别交给下游服务。

### 从候选图里选一张

文生图面板集中配置模型和生成参数，并展示候选图片。确认主体和构图以后，选中一张进入图生视频。图片阶段就能发现的问题，先在这里修改。

### 配乐与合成

视频和音乐由各自的服务生成。可以先核对哪一步成功，再用现成结果进入合成。输出前检查画面连贯性、音乐音量和目标时长；外部接口或权限变化可能影响其中某一步。

## 快速开始

### 环境要求

- Python 3.8+
- FFmpeg（需加入 `PATH`，可用 `ffmpeg -version` 验证）
- 对应模型服务的有效 API 凭据：豆包 API Key（提示词生成）、LibLibAI Access/Secret Key（文生图）、火山引擎 Access/Secret Key（图生视频与文生音乐）

### 安装与启动

1. 克隆仓库并创建虚拟环境：

```bash
git clone https://github.com/toki-plus/ai-video-workflow.git
cd ai-video-workflow
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate
```

2. 安装依赖：

```bash
pip install -r requirements.txt
```

3. 配置凭据（建议通过环境变量，程序自动读取；也可启动后在 "API 密钥" 标签页中填写）：

```text
DOUBAO_API_KEY
LIBLIB_AK
LIBLIB_SK
JIMENG_AK
JIMENG_SK
```

4. 运行程序：

```bash
python ai-video-workflow.py
```

典型使用路径：选择主题与场景生成提示词并人工确认 → 文生图并翻页选出满意的候选图 → 图生视频 → 生成配乐并合成最终视频（产物保存在 `output` 目录，可随时一键重置开始新一轮）。

## 工作流

```text
Creative brief
    -> Prompt generation
    -> Human review
    -> Text-to-image
    -> Image selection
    -> Image-to-video
    -> Music generation
    -> Media composition
    -> Final review
```

## 技术设计

- `LiblibClient`：文生图任务提交与状态查询
- `JimengI2VClient`：图生视频服务适配
- `JimengMusicClient`：音乐生成服务适配
- `AIGenerationPipeline`：跨服务工作流编排，统一处理异步轮询、超时与失败恢复
- `PromptGenerationStrategy`：可扩展提示词策略，预设主题与场景以策略形式注册
- `MainWindow`：参数、预览和任务状态管理

主要技术：Python、PyQt5、Volcengine SDK、LibLibAI API、FFmpeg/媒体处理库。

## 使用边界

- 不同供应商的接口、配额和模型行为可能发生变化。
- 生成结果应经过人工审核，并遵守素材版权与模型服务条款。
- API 凭据只能保存在安全的本地环境中，不要提交到仓库。
- 当前实现以原型验证为主，尚未建立完整的自动化测试与 CI。

## 📂 更多项目

- [video-mover](https://github.com/toki-plus/video-mover) — 多平台内容分发自动化流水线：素材处理、文案生成、定时调度与多平台适配
- [ai-highlight-clip](https://github.com/toki-plus/ai-highlight-clip) — 长视频智能初筛：Whisper 转写 + LLM 评分 + 人工终审，分钟级定位高光片段
- [ai-ttv-workflow](https://github.com/toki-plus/ai-ttv-workflow) — 文案到短视频的桌面工作流，关键节点保留人工确认
- [ai-mixed-cut](https://github.com/toki-plus/ai-mixed-cut) — 素材库结构化与脚本重组的视频再创作工作流
- [ai-trader-for-mt4](https://github.com/toki-plus/ai-trader-for-mt4) — LLM×MT4 受控执行框架：工具约束、风控规则、状态管理与异步桥接
- [ai-trader-for-mt5](https://github.com/toki-plus/ai-trader-for-mt5) — 面向 MT5 的 AI 交易助手与 EA 工程化框架
- [auto-usps-tracker](https://github.com/toki-plus/auto-usps-tracker) — 跨境电商批量物流追踪与 Excel 报告自动化
- [AB-Video-Deduplicator](https://github.com/toki-plus/AB-Video-Deduplicator) — 基于高帧率抽帧混合的视频再创作实验工具
- [netease-downloader](https://github.com/toki-plus/netease-downloader) — 网易云音乐下载桌面应用：扫码登录、下载队列、ID3 元数据写入

## 联系作者

如果你也对这个项目感兴趣，欢迎为它点亮一颗 Star。你的支持是我继续更新的动力。

如果你想进一步了解项目、有使用反馈，或希望探讨合作，欢迎通过[我的 GitHub 主页](https://github.com/toki-plus)联系我。

## 许可证

详见仓库中的 [LICENSE](./LICENSE)。
