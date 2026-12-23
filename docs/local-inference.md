# Local GPU inference

The optional Compose profile `ai` runs the pinned llama.cpp server and an official digest-pinned NGINX Alpine gateway. The Python CLI continues to run on the host. Starting the profile does not enable application AI processing. No database migration is required for this deployment change.

## Before the switch

Use a current Docker Engine (28 or newer), Compose 2.33.1 or newer with GPU support, the NVIDIA container runtime and the existing verified local model. Work from the repository root. The model, secret and `.env` stay out of Git. The following preflight leaves the manual container running.

```sh
test -r models/Qwen3-4B-Q4_K_M.gguf
test -f secrets/ai_api_key || .venv/bin/python scripts/init_ai_key.py
stat -c '%a %u:%g %n' secrets/ai_api_key
git check-ignore secrets/ai_api_key models/Qwen3-4B-Q4_K_M.gguf .env
docker compose config -q
docker compose --profile ai config -q
docker compose --profile ai pull gateway
docker inspect -f '{{.HostConfig.AutoRemove}} {{.State.Status}}' threatcortex-llm
nvidia-smi
```

Expect mode 600 and the local owner's UID and GID. The inspected manual container had auto-remove disabled. If the output changes to true, stopping that container will remove it. Preserve its launch configuration before continuing. The optional pull retrieves NGINX only. Do not run an unscoped Compose up or down for this operation.

The ignored local `.env` should contain the following nonsecret settings. Keep all existing database values. Adjust the numeric IDs to match the key owner on another host. Use a non-root account. The local file bind mount retains host permissions.

```dotenv
AI_ENABLED=false
AI_ENDPOINT=http://127.0.0.1:8080/v1/chat/completions
AI_MODEL=Qwen3-4B-Q4_K_M
AI_JSON_SCHEMA=true
AI_API_KEY_FILE=secrets/ai_api_key
AI_UID=1000
AI_GID=1000
```

The generator uses 32 random bytes encoded as 64 lowercase hex characters. It refuses to overwrite an existing file. Both containers receive the same read-only file at `/run/secrets/ai_api_key`. The host client also supports a nonempty `AI_API_KEY` override supplied by a trusted environment. The override takes precedence over the file. Leave it unset for this stack. Never put the key in CLI arguments, URLs, source control or shell tracing. Avoid full Compose config output, container environment dumps and `nginx -T` because they can reveal secrets.

## Switch only when ready

Stop the manual server to release GPU memory. Retain the stopped container for rollback. Only the two named Compose services are targeted.

```sh
docker stop threatcortex-llm
docker compose --profile ai up -d --wait --wait-timeout 240 inference gateway
docker compose --profile ai ps inference gateway
docker compose --profile ai port gateway 8080
```

Confirm both services are healthy and only the gateway publishes `127.0.0.1:8080`. Do not submit credentials if a different process owns the port. The gateway uses Docker service-name resolution at startup. Recreate the gateway if the inference container is replaced and its address changes.

## Manual verification

Keep `AI_ENABLED=false` during these checks. The verification script contacts only the fixed local gateway. It sends a short synthetic prompt and suppresses both the key and model response. No article or database is involved.

```sh
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8080/health
docker compose --profile ai exec -T inference nvidia-smi
.venv/bin/python scripts/verify_ai_gateway.py
nvidia-smi
```

Look for the RTX 4060 and model GPU memory consumption. If GPU process accounting is unavailable, observe utilization during the probe with `nvidia-smi -l 1` in another terminal. GPU visibility alone does not establish model offload. The probe expects HTTP 403 for browser requests, 404 for unapproved paths, 405 for the wrong method and 401 without a key on protected routes. It then checks the authenticated model alias and completion.

Only after successful verification, opt in for one read-only analysis if desired. This requires a populated database at revision 0004 or later. The temporary setting expires with the command.

```sh
AI_ENABLED=true .venv/bin/python -m threatcortex.analysis --limit 1
```

## Shutdown and rollback

Leave application AI disabled. Stop only the two AI services. To return to the prior manual deployment, run the last command after both services stop. The manual deployment retains its original networking and authentication limitations.

```sh
docker compose --profile ai stop gateway inference
docker start threatcortex-llm
```

For a normal shutdown omit the last line. To restart the Compose services repeat the switch procedure with the manual container stopped. Avoid `docker compose down` and volume removal. To rotate a key, stop both services, securely archive or retire the old key, generate a new one and recreate both named services with `--force-recreate`. Repeat authentication checks before use.

## Boundaries and limitations

- The [pinned llama.cpp server](https://github.com/ggml-org/llama.cpp/blob/6a72ead8115d17ffe8d37bd32d49cd1135548f96/tools/server/README.md) uses one GPU, all possible GPU layers, 4096 context tokens and one slot. It starts offline with reasoning, WebUI, agent tools and the UI MCP proxy disabled. The application requests at most 768 completion tokens. Template and tokenizer overhead can still exhaust the server context. Review model compatibility before changing weights.
- The model has only the internal network and no published ports. The gateway has a second network for host publishing. Neither container joins the database network. The gateway has potential outbound connectivity on its edge network. Its configured upstream is fixed. Internal Docker networks do not protect against the host, Docker administrators, attached peers or a compromised gateway.
- NGINX verifies the exact bearer header on model discovery and chat. llama.cpp verifies chat again. The gateway creates a mode-600 NGINX include on its temporary filesystem. The key remains visible to processes with access to either container or the host account. Loopback HTTP provides no server authentication or encryption. Protect the host, Docker socket and listener. Only use trusted local clients.
- Only GET health is public. GET models and POST JSON chat require the key. Other routes, query strings, browser origin and fetch metadata, and unexpected hosts are rejected. CORS headers are removed. Headers alone cannot reliably identify browsers. The gateway enforces 12 KiB request bodies, five-second header, ten-second body and three-second upstream connection timeouts, and a 55-second upstream read inactivity timeout. It does not validate the model payload schema. A local key holder can supply their own prompts and request options.
- Both services run without Linux capabilities with read-only roots, restricted temporary storage and no privilege escalation. GPU access still depends on the NVIDIA driver and host kernel. Application-level controls do not sandbox a compromised server. NGINX access logs, server logs and Docker log collection for these services are disabled. This limits troubleshooting. Use health status and the verification script.
