# 接手说明

这份文件给下一位接手 `minxiangnan/vaultwarden` 的人。事实以仓库里的代码、工作流和 GitHub API 为准。写这份说明时核对过的 `main` 是 `e9870c5463dc6e8791285afccf562e389c4adbcd`。合并本文之后 `main` 会再向前走一个合并提交，用下面的命令看当前指针：

```bash
git fetch origin main --tags
git rev-parse origin/main
```

仓库默认分支已经是 `main`。上游是 `dani-garcia/vaultwarden`。本仓库不要用 Docker Hub 上的 `vaultwarden/server` 代替自己的镜像。

## 1. 这个 fork 加了什么

上游 Vaultwarden 继续提供 Bitwarden 兼容的密码库 API。这个 fork 在上面加了两块，都只存在于本仓库的二进制里：

1. 独立验证器条目，登录后走 `/api/authenticator`。`name`、`issuer`、`secret`、`notes` 仍是客户端 EncString，服务器不解密。`algorithm`、`digits`、`period`、`favorite`、`sortOrder` 是明文。
2. 可选的 MCP。用户在扩展或 Android 里明确放行某条验证码后，服务器另存一份用 MCP 令牌派生密钥密封的副本。AI 客户端用 `POST /mcp` 按别名取当前六位码。令牌明文不落库，只存 SHA-256 和盐。

关键文件：

| 路径 | 作用 |
| --- | --- |
| `src/api/core/authenticator.rs` | `/api/authenticator` |
| `src/db/models/authenticator.rs` | 条目表和 JSON |
| `src/api/core/ciphers.rs` | `GET /api/sync` 里的 `authenticatorEntries` |
| `src/api/core/accounts.rs` | 轮换用户密钥时暂存旧密钥 |
| `src/api/notifications.rs` | WebSocket 类型 30、31、32 |
| `src/api/core/mcp_access.rs` | 登录会话下的 `/api/mcp/*` |
| `src/api/mcp.rs` | `POST /mcp` |
| `src/mcp/` | 别名、HKDF、TOTP、限速、stdio |
| `src/main.rs` | 挂载 `/api`、`/mcp`，以及子命令 `hash`、`mcp-stdio` |
| `docker/Dockerfile.zh` | 本 fork 的镜像，默认只编译 SQLite，不含网页保险库 |
| `docker-compose.yml` | 本机试用 |
| `docker-compose.prod.yml` | Caddy 在 80/443，Vaultwarden 不映射到宿主机 |
| `docs/zh-authenticator-deploy.md` | 短部署 |
| `docs/zh-production.md` | 有域名的生产步骤 |
| `.github/workflows/zh-authenticator-image.yml` | 本 fork 的 GHCR 镜像 |

路由挂在 `src/main.rs`：`/api` 用 `api::core_routes()`，`/mcp` 用 `api::mcp_routes()`，`/notifications` 用通知路由。

本 fork 的数据库迁移在 `migrations/{sqlite,mysql,postgresql}/`，三套都要有：

- `2026-11-15-120000_add_authenticator_entries`：表 `authenticator_entries`
- `2026-11-23-120000_add_authenticator_legacy_key`：`users.authenticator_legacy_key` 和 `authenticator_legacy_key_id`
- `2026-11-23-180000_add_mcp_access`：表 `mcp_tokens`、`mcp_entries`、`mcp_audit`

服务启动时自己跑迁移。换数据库引擎不会把旧数据搬过去。

## 2. 本地构建和给客户端联调

工具链以仓库为准：

```bash
rustc --version
cargo --version
```

写这份说明时是 `rustc 1.99.1`、`cargo 1.99.1`。`rust-toolchain.toml` 的 channel 是 `1.99.1`。`Cargo.toml` 的 `rust-version` 是 `1.97.1`，这是 CI 里的 MSRV。默认 features 是空的，必须显式选一个数据库，否则编译失败。

```bash
cargo build --features sqlite
cargo test --features sqlite
cargo clippy --features sqlite --all-targets -- -D warnings
cargo fmt --all -- --check
```

`sqlite` 把 SQLite 静态链进二进制。`mysql` 和 `postgresql` 需要系统库。CI（`.github/workflows/build.yml`）在 Ubuntu 上安装 `libmariadb-dev-compat`、`libpq-dev`、`libssl-dev`、`pkg-config`，并且给 MySQL 客户端固定环境变量，避免 `pkg-config` 让依赖反复重编：

```bash
sudo apt-get install -y --no-install-recommends openssl build-essential libmariadb-dev-compat libpq-dev libssl-dev pkg-config
lib_dir="$(pkg-config --variable=libdir mysqlclient)"
version="$(pkg-config --modversion mysqlclient)"
export MYSQLCLIENT_NO_PKG_CONFIG=1
export LIBMARIADB_NO_PKG_CONFIG=1
export MYSQLCLIENT_LIB_DIR="$lib_dir"
export MYSQLCLIENT_VERSION="$version"
export RUSTFLAGS="-Dwarnings"
cargo test --profile ci --features sqlite
cargo test --profile ci --features mysql
cargo test --profile ci --features postgresql
cargo clippy --profile ci --features sqlite,mysql,postgresql,enable_mimalloc,s3,unsafe_test_mode
```

CI 的 Build 工作流只在这些路径变化时运行：`src/**`、`migrations/**`、`Cargo.*`、`build.rs`、`rust-toolchain.toml`、`rustfmt.toml`、`diesel.toml`、`macros/**`、`docker/Dockerfile.j2`、`docker/DockerSettings.yaml`、`.github/workflows/build.yml`。只改文档不会触发它。

`cargo test` 编的是测试二进制，不一定更新 `target/debug/vaultwarden`。要跑服务器就单独构建：

```bash
cargo build --features sqlite
```

`scripts/e2e-mcp.sh` 在不用 Docker 时的环境就是联调扩展和 Android 的本机起法。端口和数据目录按那个脚本：

```bash
mkdir -p data/e2e-mcp
export DATA_FOLDER="$PWD/data/e2e-mcp"
export ROCKET_ADDRESS=127.0.0.1
export ROCKET_PORT=8123
export DOMAIN=http://127.0.0.1:8123
export SIGNUPS_ALLOWED=true
export SIGNUPS_VERIFY=false
export ENABLE_WEBSOCKET=true
export MCP_ENABLED=true
export WEB_VAULT_ENABLED=false
./target/debug/vaultwarden
```

`DOMAIN` 必须和客户端里填的服务器 URL 一致，带协议，末尾不要斜杠。本机可以用 `http://127.0.0.1:8123`。生产环境的扩展实时推送需要 HTTPS。镜像默认 `WEB_VAULT_ENABLED=false`，没有网页保险库；扩展和 Android 走 API。`/admin` 仍在。

扩展仓库是 `minxiangnan/bitwarden-clients`，`main` 上有 `libs/common/src/vault/models/response/authenticator-entry.response.ts`。Android 仓库是 `minxiangnan/bitwarden-android`，`main` 上有 `network/src/main/kotlin/com/bitwarden/network/api/AuthenticatorApi.kt`。客户端把服务器 URL 设成上面的 `DOMAIN`，用登录得到的访问令牌，不是 MCP 令牌。

版本字符串来自环境变量 `VW_VERSION`，没有就读 git（`build.rs`）。看二进制版本：

```bash
./target/debug/vaultwarden --version
```

## 3. 版本、标签和合并

产品标签是 `v-zh-authenticator-1.2.x`，以及更早的 `1.0.0`、`1.1.0`。它们是轻量标签，指向提交，不是分支。写这份说明时：

| 标签 | 提交 |
| --- | --- |
| `v-zh-authenticator-1.0.0` | `f440927a1b8d38771fe0c4ef93e61b7d92a82434` |
| `v-zh-authenticator-1.1.0` | `ecb819ee7864db17d75a176c93fd8ed1cea0ad7d` |
| `v-zh-authenticator-1.2.0` | `e2097d2e01d0c2b5bc4202d24e42fa053e3e7a34` |
| `v-zh-authenticator-1.2.1` | `f264be94746197ad82c3bf6a9f8422b5245d99f0` |
| `v-zh-authenticator-1.2.2` | `4ad8233a28f513a954e5f52f67fd96786422fa5a` |
| `v-zh-authenticator-1.2.3` | `bd7406a988d869cf7c9e12a17fe891d6557988a3` |

每一个标签都必须是 `main` 的祖先。禁止 squash，禁止 rebase 到 `main` 上，否则标签指向的提交不再是 `main` 的祖先。仓库设置允许 squash（`allow_squash_merge` 为真），GitHub 界面不要选 Squash。用合并提交：

```bash
git checkout main
git pull origin main
git merge --no-ff <分支名>
git push origin main
```

合并后检查：

```bash
git fetch origin main --tags
for t in v-zh-authenticator-1.0.0 v-zh-authenticator-1.1.0 \
  v-zh-authenticator-1.2.0 v-zh-authenticator-1.2.1 \
  v-zh-authenticator-1.2.2 v-zh-authenticator-1.2.3
do
  git merge-base --is-ancestor "$t" origin/main && echo "ancestor $t $(git rev-parse "$t")"
done
```

写这份说明时，上面六条都是 `origin/main` 的祖先。不要移动或删除已有标签。`1.0.0` 和 `1.1.0` 的 Release `target_commitish` 在 API 里是已经删除的分支名；`1.2.3` 的 `target_commitish` 是字符串 `main`。以 `git rev-parse <标签>` 为准，不要以 Release 对象里的 `target_commitish` 为准。

## 4. 发布

有两条名字里带发布的工作流，只有一条会给这个 fork 打镜像。

`.github/workflows/release.yml` 的 `docker-build` 任务有条件 `github.repository == 'dani-garcia/vaultwarden'`。在本仓库里它不会构建、也不会推镜像。它监听的标签是 `[1-2].[0-9]+.[0-9]+`，不是 `v-zh-authenticator-*`。

本 fork 的镜像工作流是 `.github/workflows/zh-authenticator-image.yml`。触发：

- `push` 到 `main`
- `push` 标签 `v-zh-authenticator-*`
- `workflow_dispatch`

它用 `docker/Dockerfile.zh` 打 `linux/amd64`（`ubuntu-24.04`）和 `linux/arm64`（`ubuntu-24.04-arm`），再合成清单。浮动标签始终是 `ghcr.io/minxiangnan/vaultwarden:zh-authenticator`。只有 `github.ref_type` 为 `tag` 时，才再打 `ghcr.io/minxiangnan/vaultwarden:<标签名>`。推到 `main` 时 `VW_VERSION` 会变成 `main`，因为构建参数用的是 `github.ref_name`。

Linux 二进制不是这条工作流打的。已有 Release 上的 `vaultwarden-linux-x86_64` 是本机 `VW_VERSION=<标签> cargo build --release --features sqlite` 之后，用 GitHub Release API 上传的。`1.2.3` 的 Release 存在，资产数量是 0。`1.2.2` 带有二进制、compose、`.env` 示例、Caddyfile 和备份脚本。

查 Release 和工作流：

```bash
gh api repos/minxiangnan/vaultwarden/releases/tags/v-zh-authenticator-1.2.3 \
  --jq '{tag:.tag_name,target:.target_commitish,assets:[.assets[].name],url:.html_url}'
gh run list --repo minxiangnan/vaultwarden --workflow zh-authenticator-image.yml --limit 10
```

写这份说明时，镜像工作流唯一成功的一次是标签 `v-zh-authenticator-1.1.0`，run `45197144175`。用匿名 pull 令牌查 GHCR（不要把令牌写进日志）：

- `ghcr.io/minxiangnan/vaultwarden:zh-authenticator` 和 `:v-zh-authenticator-1.1.0` 都是 200，清单摘要都是 `sha256:c2ed2a631f33be995e5e14d1af8bdc22612f34367c328c7c5bf85a72b107e240`，平台是 `linux/amd64` 和 `linux/arm64`。
- `:v-zh-authenticator-1.2.0`、`1.2.1`、`1.2.2`、`1.2.3` 都是 404。

还要人做的事：从这个集成身份推送分支或标签，不会启动 Actions。对 `workflow_dispatch` 的调用返回 403，正文是 `Resource not accessible by integration`。要更新浮动标签或打出 `1.2.x` 镜像，请用自己的 GitHub 账号在 Actions 里手动跑 `zh-authenticator image`，或从自己的账号推一个能触发工作流的提交。不要为了重跑而删除已有标签，删除会暂时让 Release 和标签脱开。也不要用本地单架构 `docker push` 覆盖 `zh-authenticator`，那会换掉现在的多架构清单。

## 5. 部署

生产步骤在 `docs/zh-production.md`。本机试用在 `docs/zh-authenticator-deploy.md` 和 `docker-compose.yml`。这台写说明的环境没有 `docker` 命令，compose 文件是按内容核对的，没有在这里执行 `docker compose config`。

生产：

```bash
cp .env.example .env
docker compose -f docker-compose.prod.yml run --rm --no-deps --entrypoint /vaultwarden vaultwarden hash
docker compose -f docker-compose.prod.yml up -d
```

`vaultwarden hash` 把口令读进来，打印 Argon2id PHC。`.env` 里的 `ADMIN_TOKEN` 用单引号包住整行，因为哈希里有 `$`。不要在 compose 的 `environment:` 里用 `${ADMIN_TOKEN}` 再插一遍，插值会把 `$` 吃掉。生产文件把口令只放在 `env_file`。

环境变量名（只列名字，值放在不提交的 `.env`）：

`DOMAIN`、`DOMAIN_HOST`、`ACME_EMAIL`、`ADMIN_TOKEN`、`SIGNUPS_ALLOWED`、`SIGNUPS_VERIFY`、`INVITATIONS_ALLOWED`、`INVITATION_ORG_NAME`、`SMTP_HOST`、`SMTP_FROM`、`SMTP_FROM_NAME`、`SMTP_PORT`、`SMTP_SECURITY`、`SMTP_USERNAME`、`SMTP_PASSWORD`、`MCP_ENABLED`、`MCP_RATELIMIT_BURST`、`MCP_RATELIMIT_SECONDS`、`LOG_LEVEL`、`EXTENDED_LOGGING`、`DATABASE_URL`、`POSTGRES_PASSWORD`、`MYSQL_PASSWORD`、`VW_IMAGE_TAG`、`VW_VERSION`、`DATA_FOLDER`、`ROCKET_PROFILE`、`ROCKET_ADDRESS`、`ROCKET_PORT`、`WEB_VAULT_ENABLED`、`ENABLE_WEBSOCKET`、`IP_HEADER`、`HOST_PORT`、`VW_FEATURES`。

`config.rs` 里 `mcp_enabled` 默认是 false。compose 里 `MCP_ENABLED` 默认是 true。`SIGNUPS_ALLOWED` 在 compose 里默认 false。邀请依赖 `INVITATIONS_ALLOWED` 和 SMTP。管理页邀请会写 `invitations` 行，扩展和 Android 用这个邮箱创建账户。镜像没有网页保险库，邮件里的 `/#/accept-organization/` 链在这台服务器上打不开。

升级：先 `scripts/vw-backup.sh`（SQLite 在线 `.backup`，再打包附件、`rsa_key.pem`、`config.json`）。然后拉新镜像或新提交，再 `docker compose -f docker-compose.prod.yml up -d`。启动时自动迁移。恢复用 `scripts/vw-restore.sh`。Postgres 或 MySQL 不用这两个脚本，分别用 `pg_dump` 和 `mysqldump`，并同样留下 `rsa_key.pem`。

可选数据库要重新构建，发布的 GHCR 镜像只有 SQLite：

```bash
VW_FEATURES=sqlite,postgresql docker compose \
  -f docker-compose.prod.yml -f docker-compose.postgres.yml up -d --build
```

MySQL 把 `VW_FEATURES` 换成 `sqlite,mysql`，并加上 `docker-compose.mysql.yml`。`DATABASE_URL` 的协议必须是 `postgresql://` 或 `mysql://`。

`docker/Dockerfile.zh` 的 `ARG VW_VERSION` 默认仍写着 `v-zh-authenticator-1.2.2`。`docker-compose.prod.yml` 的默认是 `v-zh-authenticator-1.2.3`。工作流构建时用 ref 名覆盖这个参数。

## 6. `/api/authenticator` 契约

登录后的访问令牌放在 `Authorization: Bearer`。没有令牌时，这个 fork 的 `Headers` 守卫返回 401。官方 Vaultwarden 和上游 `dani-garcia/vaultwarden` 没有这些路由，请求落到 404。客户端用 404 判断「这不是本 fork」。`MCP_ENABLED=false` 不会关掉 `/api/authenticator`，只会让 `/api/mcp/*` 和 `/mcp` 返回 404，正文是 `{"error":"MCP is disabled"}`。Android 的 `AuthenticatorApi` 把 `GET mcp/status` 的 404 当成 MCP 关闭。

列表 `GET /api/authenticator`：

```json
{
  "data": [],
  "object": "list",
  "continuationToken": null
}
```

`data` 里每一项，以及 `GET /api/authenticator/<uuid>`、创建和更新的响应，都是：

```json
{
  "id": "uuid",
  "name": "EncString",
  "issuer": null,
  "secret": "EncString",
  "algorithm": "SHA1",
  "digits": 6,
  "period": 30,
  "notes": null,
  "favorite": false,
  "sortOrder": 0,
  "revisionDate": "",
  "creationDate": "",
  "object": "authenticatorEntry"
}
```

这和扩展 `AuthenticatorEntryResponse`、Android `GET authenticator` 一致。`GET /api/sync` 另外带上同形的 `authenticatorEntries`，以及 `authenticatorKeyRotation`：`required`、`wrappedOldUserKey`、`oldUserKeyId`、`object` 为 `authenticatorKeyRotation`。

`POST /api/authenticator` 和 `PUT /api/authenticator/<uuid>` 的正文是 camelCase：`id`、`name`、`issuer`、`secret`、`algorithm`、`digits`、`period`、`notes`、`favorite`、`sortOrder`、`revisionDate`。`name` 和 `secret` 必填，必须是 EncString（`类型.载荷`，类型 0 到 7）。`algorithm` 只能是 `SHA1`、`SHA256`、`SHA512`，缺省 `SHA1`。`digits` 是 5 到 10，缺省 6。`period` 是 1 到 86400，缺省 30。省略的可选字段按缺省写回，不是保留旧值。

`POST` 可以带客户端生成的 UUID。同一个用户再次 `POST` 同一个 `id` 会更新那一行。这个 id 已被别人占用则拒绝。`PUT` 和带 `revisionDate` 的更新：客户端送来的时间比库里的 `revisionDate` 更旧时返回 409，正文是 `Authenticator entry was changed on another device. Sync and try again.` 不送 `revisionDate` 的旧客户端仍能写入。非法时间返回 400。

`DELETE /api/authenticator/<uuid>` 成功是空响应，并删掉该条目对应的 MCP 副本。

WebSocket：`POST /notifications/hub/negotiate`，然后连接 `/notifications/hub`。创建、更新、删除的 `Type` 分别是 30、31、32（`SyncAuthenticatorCreate`、`SyncAuthenticatorUpdate`、`SyncAuthenticatorDelete`）。载荷含 `Id`、`UserId`、`RevisionDate` 和 `ContextId`（写操作的设备 id）。官方客户端忽略不认识的类型。需要 `ENABLE_WEBSOCKET=true`。Caddy 对 `/notifications/hub` 要放行 WebSocket。

登录会话下的 MCP 管理，路径相对 `/api`，和 Android `AuthenticatorApi` 一致：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/mcp/status` | `object` 为 `mcpStatus`。MCP 关闭时 404 |
| POST | `/api/mcp/token` | 明文 `token` 只出现这一次，`object` 为 `mcpToken` |
| PUT | `/api/mcp/token/enc` | 存用户密钥包过的 `tokenEnc`，拒绝 `vw_mcp_` 开头的明文 |
| POST | `/api/mcp/token/rotate` | 轮换，旧副本失效 |
| DELETE | `/api/mcp/token` | 吊销 |
| GET | `/api/mcp/entries` | 摘要，不含密文 |
| PUT | `/api/mcp/entries/<source>/<sourceId>` | `source` 是 `authenticator` 或 `cipher` |
| DELETE | `/api/mcp/entries/<source>/<sourceId>` | 取消放行 |
| GET | `/api/mcp/audit` | 审计，不含令牌和验证码 |

AI 端点是 `POST /mcp`，`Authorization: Bearer vw_mcp_...`，JSON-RPC。工具是 `list_totp_aliases`、`get_totp_code`（参数 `alias`）、`search_totp`（参数 `query`）。多个候选只返回候选，不返回验证码。无效和已吊销都是 401，同一句话。过频是 429。`GET /mcp` 在启用时是 405。进程子命令 `vaultwarden mcp-stdio` 读 `MCP_URL` 和 `MCP_ACCESS_TOKEN`，把 stdio 转到这个端点。

## 7. 坑、教训和还没做完的事

- 集成身份推上去的提交和标签不会触发 Actions。`workflow_dispatch` 是 403。镜像仍停在 `1.1.0` 那次成功构建。`1.2.x` 的 GHCR 标签是 404。浮动标签 `zh-authenticator` 的摘要和 `v-zh-authenticator-1.1.0` 相同。
- 不要 squash，不要把标签从原来的提交挪走。仓库允许 squash，合并时要选 merge commit。
- `Dockerfile.zh` 的默认版本参数还是 `1.2.2`，compose 生产文件的默认是 `1.2.3`。以工作流或显式 `VW_VERSION` 为准。
- `v-zh-authenticator-1.2.3` 的 GitHub Release 没有资产。二进制要自己用 `VW_VERSION` 打好再上传。Release 的 `target_commitish` 不可靠。
- `release.yml` 不会给这个 fork 发镜像。
- 只改 Markdown 不会跑 Build 工作流。Rust 改动才跑。
- `cargo test` 不保证写出你要运行的 `target/debug/vaultwarden`。
- 静态管理页被 `include_bytes!` 进二进制。改 CSS 或模板后要重新构建并重启进程。
- 管理页破坏性操作走奶油色确认框。调色是 `#FAF9F5`、`#E8E6DC`、`#C4532A`。不要把管理页改回黑底。
- 生产日志保持 `LOG_LEVEL=info`，不要开 `EXTENDED_LOGGING`。审计不记令牌和六位码。
- 邀请只对那一个邮箱有效，而且只用一次。发出后应马上在客户端创建账户。
- 官方 Bitwarden Android 能连密码库，没有本 fork 的验证器同步和 MCP 开关。验证器用 `minxiangnan/bitwarden-android` 和 `minxiangnan/bitwarden-clients`。
- 已合并的 `cursor/*` 分支在 `main` 收齐后删除过。不要再把那些分支名当成现行线。现行线是 `main`。
