# Configuration

## Configuration sources and precedence

RedAlert loads its flat `config.toml` from the RedAlert home directory.
Environment variables override values in that file; command-specific CLI flags
override the loaded configuration for that invocation.

The loader also reads `.env` files from the current working directory and the
RedAlert home directory. Existing process environment variables are not
overwritten by `.env` values. Do not commit `.env` files or API keys.

Set the home directory with:

```sh
redalert --home ./redalert-data config --show
# or
REDALERT_HOME=./redalert-data redalert config --show
```

`--home` is also accepted by individual subcommands, for example:
`redalert config --home ./redalert-data --show`.

## Provider presets

| Provider | Default endpoint | Default model | API-key environment variable |
|---|---|---|---|
| `ollama` | `http://localhost:11434/v1` | `qwen3-coder` | Not required |
| `lmstudio` | `http://localhost:1234/v1` | `local-model` | Not required |
| `openai` | `https://api.openai.com/v1` | `gpt-4.1-mini` | `OPENAI_API_KEY` |
| `openrouter` | `https://openrouter.ai/api/v1` | `openrouter/auto` | `OPENROUTER_API_KEY` |
| `deepseek` | `https://api.deepseek.com/v1` | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| `groq` | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` |
| `together` | `https://api.together.xyz/v1` | `Qwen/Qwen2.5-Coder-32B-Instruct` | `TOGETHER_API_KEY` |
| `custom` | Set your own | `model` | `REDALERT_API_KEY` |

The custom provider is for OpenAI-compatible endpoints. Set `REDALERT_BASE_URL`
to the API base URL expected by the client (typically the endpoint ending in
`/v1`).

## Configure from the CLI

```sh
redalert config --provider deepseek
redalert config --provider custom --base-url https://llm.example.invalid/v1 --model my-model
redalert config --show
```

Supported config fields for `--set KEY=VALUE`:

`provider`, `base_url`, `api_key`, `model`, `temperature`, `max_tokens`,
`stream`, `max_steps`, `subagent_max_steps`, `request_timeout`,
`max_tool_output`, `home`, and `workspace`.

Example:

```sh
redalert config --set max_steps=18 --set stream=false
```

API keys are masked in `config --show`; avoid putting secrets directly in
shell history or process arguments. Prefer environment variables or a
permission-restricted `.env` file.

## Environment variables

| Variable | Purpose |
|---|---|
| `REDALERT_HOME` | Configuration/database home |
| `REDALERT_PROVIDER` | Provider preset |
| `REDALERT_BASE_URL` | API base URL |
| `REDALERT_API_KEY` | API key for the configured endpoint |
| `REDALERT_MODEL` | Model name |
| `REDALERT_TEMPERATURE` | Sampling temperature |
| `REDALERT_MAX_TOKENS` | Maximum generated tokens |
| `REDALERT_MAX_STEPS` | Orchestrator step budget |
| `REDALERT_SUBAGENT_MAX_STEPS` | Specialist step budget |
| `REDALERT_TIMEOUT` | Request timeout |
| `REDALERT_STREAM` | Enable/disable streaming |
| `REDALERT_WORKSPACE` | Default workspace override |
| `OPENAI_API_KEY` | OpenAI preset key |
| `OPENROUTER_API_KEY` | OpenRouter preset key |
| `DEEPSEEK_API_KEY` | DeepSeek preset key |
| `GROQ_API_KEY` | Groq preset key |
| `TOGETHER_API_KEY` | Together AI preset key |

Boolean environment values for `REDALERT_STREAM` accept `1`, `true`, `yes`, or
`on` as true; other non-empty values are treated as false.

## Runtime data

The RedAlert home contains `config.toml` and `redalert.db`. The default
workspace is `<home>/workspace`; per-session workspaces are created beneath
it. Reports are exported to `<home>/reports` by default in the TUI. Headless
runs export reports in the session workspace's `reports` directory.

Keep the home directory private: it may contain API credentials, session
transcripts, findings, notes, and collected lab data.
