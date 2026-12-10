# AI Video Workflow · From a prompt to a scored video

[简体中文](./README.md)

Write prompts, compare generated images, animate the image you select, and add music from one desktop app. Follow the intermediate results to see how several generative services contribute to the final clip.

Public desktop prototype source. External services generate the images, video, and music, so availability depends on their current account and API requirements.

[Background](#context) · [Screenshots](#screenshots-and-demo) · [Workflow](#using-the-interface-and-workflow) · [Quick start](#quick-start) · [Contact](#contact)

## Context

Generative-video workflows often depend on several models and vendors: one interprets the brief, another creates images, and others generate video or music. Moving prompts and files manually between services increases waiting time, version-management overhead, and retry effort.

AI Video Workflow organizes the steps into a visual pipeline and allows users to review and select outputs at key stages.

## Who it is for

Creators who want to connect image, video, and music generation for one piece of work, and developers studying how to integrate several generation services.

## Example workflow

Describe a scene, generate several images, and pick one. Animate that image, then generate music that fits the scene. The app keeps candidates and previews visible along the way.

## Screenshots and demo

<p align="center">
  <img src="./assets/cover_demo_video.gif" alt="Generation example: final video" width="600"/>
  <br>
  <em>End-to-end example: from prompts to a finished video with soundtrack (animated demo).</em>
</p>

<p align="center">
  <img src="./assets/cover_software01.png" alt="Main interface: prompt generation" width="800"/>
  <br>
  <em>Main interface: prompt generation section.</em>
</p>

<p align="center">
  <img src="./assets/cover_demo_picture.png" alt="Generation example: candidate image" width="390"/>
  <br>
  <em>Generation example: a candidate image before image-to-video.</em>
</p>

<p align="center">
  <img src="./assets/cover_software02.png" alt="Main interface: image parameters" width="800"/>
  <br>
  <em>Main interface: image parameters section.</em>
</p>

## Capabilities

- **LLM prompt generation**: a built-in prompt generator powered by the Doubao LLM offers preset themes and scene combinations, producing a full set of image and music prompts plus draft titles and tags in one click (confirmed by a human before publishing)
- **Text-to-image**: submits jobs to the LibLibAI platform with a wide choice of Checkpoints, LoRA models, and sampling parameters; candidates can be generated repeatedly and compared
- **Image-to-video**: calls the Volcengine Jimeng I2V model to turn a selected still image into a smooth, natural-looking clip
- **Text-to-music**: connects to the Jimeng music model to generate a custom soundtrack from a text description of style, mood, and instrumentation
- **Asynchronous job orchestration**: polls task status across providers, collects output files, handles failure boundaries, and manages multiple candidate image, video, and audio versions
- **Composition with human selection points**: FFmpeg composes the final video from the generated footage and music; prompt confirmation, image selection, and final review all remain human decisions, with page-through navigation for comparing candidate images
- **Three-stage desktop interface**: the creation process is divided into "text-to-image → image-to-video → text-to-music & composition" stages, with centralized parameters, live media previews, task-state management, and a one-click reset in a PyQt5 UI

## Using the interface and workflow

### Prepare the prompts

Describe the scene, framing, and mood. Review the editable prompt drafts, then choose the descriptions for image, video, and music generation.

### Pick a candidate image

The image-generation panel controls the model and parameters and displays the candidates. Check the subject and composition before sending a selected image to image-to-video generation.

### Music and final assembly

Separate services generate video and music. Check which stages completed before assembling the available results. Review motion, music volume, and duration. Changes in service access can affect individual stages.

## Quick Start

### Requirements

- Python 3.8+
- FFmpeg available on `PATH` (verify with `ffmpeg -version`)
- Valid credentials for the configured providers: a Doubao API key (prompt generation), LibLibAI Access/Secret keys (text-to-image), and Volcengine Access/Secret keys (image-to-video and text-to-music)

### Installation & Launch

1. Clone the repository and create a virtual environment:

```bash
git clone https://github.com/toki-plus/ai-video-workflow.git
cd ai-video-workflow
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Configure credentials (environment variables are recommended and read automatically; they can also be entered in the "API Keys" tab after launch):

```text
DOUBAO_API_KEY
LIBLIB_AK
LIBLIB_SK
JIMENG_AK
JIMENG_SK
```

4. Run the application:

```bash
python ai-video-workflow.py
```

A typical session: pick a theme and scenes to generate prompts and confirm them → generate images and page through the candidates → run image-to-video → generate the soundtrack and compose the final video (outputs are saved to the `output` directory, and the workflow can be reset at any time).

## Workflow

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

## Technical Design

- `LiblibClient`: text-to-image submission and status polling
- `JimengI2VClient`: image-to-video provider adapter
- `JimengMusicClient`: music-generation provider adapter
- `AIGenerationPipeline`: cross-service orchestration with unified async polling, timeouts, and failure recovery
- `PromptGenerationStrategy`: extensible prompt strategies; preset themes and scenes register as strategies
- `MainWindow`: parameter, preview, and task-state management

Core technologies: Python, PyQt5, the Volcengine SDK, LibLibAI APIs, and FFmpeg/media-processing libraries.

## Limitations and Responsible Use

- Provider APIs, quotas, and model behavior may change.
- Generated outputs require human review and must comply with copyright and provider terms.
- API credentials must remain in secure local configuration and never be committed.
- The current implementation is a workflow prototype and does not yet include comprehensive automated tests or CI.

## 📂 More Projects

- [video-mover](https://github.com/toki-plus/video-mover) — Automated multi-platform content distribution pipeline: media processing, metadata generation, scheduling, platform adapters
- [ai-highlight-clip](https://github.com/toki-plus/ai-highlight-clip) — Long-video smart triage: Whisper transcription + LLM scoring + human review
- [ai-ttv-workflow](https://github.com/toki-plus/ai-ttv-workflow) — Desktop text-to-video workflow with human-in-the-loop checkpoints
- [ai-mixed-cut](https://github.com/toki-plus/ai-mixed-cut) — Video re-creation workflow via structured asset library and script reassembly
- [ai-trader-for-mt4](https://github.com/toki-plus/ai-trader-for-mt4) — LLM×MT4 controlled-execution framework: constrained tools, risk rules, state management
- [ai-trader-for-mt5](https://github.com/toki-plus/ai-trader-for-mt5) — AI trading assistant and EA engineering framework for MetaTrader 5
- [auto-usps-tracker](https://github.com/toki-plus/auto-usps-tracker) — Batch shipment tracking and Excel reporting for cross-border e-commerce
- [AB-Video-Deduplicator](https://github.com/toki-plus/AB-Video-Deduplicator) — Experimental video re-creation tool based on high-frame-rate blending
- [netease-downloader](https://github.com/toki-plus/netease-downloader) — Netease Cloud Music desktop downloader: QR login, queue, ID3 tagging

## Contact

If you’re interested in this project, consider giving it a star. Your support encourages me to keep improving it.

If you’d like to learn more, share feedback, or discuss a collaboration, you can reach me through [my GitHub profile](https://github.com/toki-plus).

## License

See [LICENSE](./LICENSE).
