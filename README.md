# 移动爱家智能插座 · 网页版 + API

把移动爱家（原和家亲）AndLink 智能插座的控制搬到网页上，并提供可调用的
HTTP REST API。有 Python 与 Go 两个实现，功能与接口完全一致，
任选其一运行即可：Python 版纯标准库、**不需要 pip 安装任何包**，
Python 3.9+ 即可；Go 版是单个二进制文件，不需要装任何运行时。

功能：手机号+短信验证码登录（滑块图形验证码自动求解）、插座列表、
多插孔逐个开关、在线状态、电压/电流/功率/用电量、设备详情、
云端定时（与官方 App 同步）、倒计时。

## 快速开始

```bash
cd aijia-socket-web
AIJIA_API_KEY=换成你自己的长随机密钥 python3 server.py
# 打开 http://127.0.0.1:8765/
```

- 不设 `AIJIA_API_KEY` 时会自动生成一个，保存在 `data/api_key.txt`（权限 0600），
  启动时也会打印出来。
- 网页上先填 API Key，再用移动爱家账号手机号收短信验证码登录。
  登录走和家亲网页版通道，不会把官方 App 顶下线。
- 可选环境变量：`HOST`（默认 `127.0.0.1`）、`PORT`（默认 `8765`）、
  `AIJIA_DATA_DIR`（默认项目下 `data/`）。

常驻运行（systemd 示例）：

```ini
[Unit]
Description=Aijia Socket Web
After=network.target

[Service]
WorkingDirectory=/opt/aijia-socket-web
Environment=AIJIA_API_KEY=换成你自己的长随机密钥
Environment=TZ=Asia/Shanghai
ExecStart=/usr/bin/python3 server.py
Restart=on-failure
User=aijia

[Install]
WantedBy=multi-user.target
```

注意时区：定时/倒计时按服务器本地时间生成，请确保服务器时区是
`Asia/Shanghai`（或如上设置 `TZ`）。


## Go 版

源码在 `go/` 目录（`main.go` + 内嵌网页 `index.html`），只用 Go 标准库，
无第三方依赖。自己构建：

```bash
cd go
go build -trimpath -ldflags='-s -w' -o aijia-socket-web .
AIJIA_API_KEY=换成你自己的长随机密钥 ./aijia-socket-web
# 打开 http://127.0.0.1:8765/
```

交叉编译到其他平台（例如给 ARM 路由器/小主机或 Windows）：

```bash
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o dist/aijia-socket-web-linux-arm64 .
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o dist/aijia-socket-web-windows-amd64.exe .
```

说明：

- 环境变量与 Python 版相同：`AIJIA_API_KEY`、`HOST`、`PORT`、
  `AIJIA_DATA_DIR`。不设 `AIJIA_DATA_DIR` 时，Go 版默认用可执行文件旁的
  `data/` 目录。
- 凭据文件格式与 Python 版兼容：同一个 `data/` 目录、同一个 API Key，
  两个版本可以互换运行，不需要重新短信登录。
- 编译出的二进制不要提交进仓库（已在 `.gitignore` 忽略 `go/dist/`），
  需要时在目标机器或本地重新构建即可。
- systemd 部署时把 `ExecStart` 换成二进制路径即可，其余同上。

## API 文档

除 `/api/health` 外，所有接口都必须带请求头 `X-API-Key: <你的密钥>`，
否则返回 401。响应统一为 `{"ok": true, "data": ...}` 或
`{"ok": false, "error": "原因"}`。

```bash
BASE=http://127.0.0.1:8765
KEY=你的API密钥
H="X-API-Key: $KEY"

# 健康检查（免鉴权）
curl $BASE/api/health

# 登录状态
curl -H "$H" $BASE/api/auth/status

# 发短信验证码（同一手机号 60 秒限流一次）
curl -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"phone":"138xxxxxxxx"}' $BASE/api/auth/send-sms

# 短信登录
curl -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"phone":"138xxxxxxxx","code":"123456"}' $BASE/api/auth/login

# 插座列表（含每孔开关状态与电压/电流/功率/用电量）
# 加 ?all=1 可看账号下全部 AndLink 设备（不只是有插孔的）
curl -H "$H" $BASE/api/devices

# 单个设备详情
curl -H "$H" $BASE/api/devices/<deviceId>

# 开关某个插孔（index 为插孔序号，从 0 开始；单孔插座 index 传 0）
curl -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"on":true,"index":0}' $BASE/api/devices/<deviceId>/power

# 定时列表
curl -H "$H" $BASE/api/devices/<deviceId>/timers

# 新建定时：工作日 22:30 关闭
# repeat 可选 daily / weekday / weekend / once / custom
# custom 时另传 "dow":[2,4]（1=周日 … 7=周六）
# 也可以直接传 "schedule":"0 30 22 ? * 2,3,4,5,6"（Quartz 风格 cron）
curl -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"time":"22:30","repeat":"weekday","on":false}' \
  $BASE/api/devices/<deviceId>/timers

# 倒计时：30 分钟后关闭
curl -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"minutes":30,"on":false}' $BASE/api/devices/<deviceId>/countdown

# 启用/停用定时
curl -X PUT -H "$H" -H 'Content-Type: application/json' \
  -d '{"enabled":false}' $BASE/api/timers/<taskId>/status

# 删除定时
curl -X DELETE -H "$H" $BASE/api/timers/<taskId>

# 退出移动账号（清除服务器保存的登录凭证）
curl -X POST -H "$H" -H 'Content-Type: application/json' -d '{}' \
  $BASE/api/auth/logout
```

设备对象示例：

```json
{
  "id": "设备ID", "name": "客厅插座", "model": "型号", "type": "",
  "connected": true,
  "channels": [{"name": "outletStatus", "index": 0, "on": true, "label": "插孔 1"}],
  "readings": {"volts": "220", "current": "0.06", "power": "12.5",
               "powerConsumption": "3.2"}
}
```

## 安全注意事项（重要）

- **不要把本服务以裸 http 暴露到公网。** API Key 和短信验证码在 http 下都是
  明文，谁拿到 Key 就能控制你家插座。推荐做法三选一：
  1. 只监听 `127.0.0.1`，通过 SSH 隧道 / Tailscale / WireGuard 访问；
  2. 前面加 Nginx/Caddy 反向代理并启用 HTTPS（Let's Encrypt 免费证书）；
  3. 仅放在内网。
- API Key 请用足够长的随机串，不要用生日、手机号之类。
- 登录凭证（sessionId 与 AndLink API_KEY）保存在 `data/credentials.enc.json`：
  用 API Key 派生的密钥 AES-CTR + HMAC 加密，文件权限 0600。
  **更换 API Key 后旧凭证无法解密，需要重新短信登录**——这是有意设计，
  避免凭证和密钥分开泄露时被直接利用。
- 本服务是非官方客户端：移动方面改接口或加强风控后可能失效；
  自动求解滑块验证码、走网页版登录通道存在账号风控风险，
  请自行评估，不要高频调用（尤其是发短信接口）。
- 服务本身不保存移动账号密码，只保存登录后的 session 凭证；
  退出登录即删除。

## 已知限制

- 只支持 AndLink 协议的插座（官方 App 里能控的爱家插座一般都是）；
  账号下的摄像头等其他设备不在控制范围内（`?all=1` 能看到但无插孔通道）。
- 定时任务的协议参数不带插孔序号，多孔插排的定时作用于哪个孔
  由云端决定；逐孔控制请用开关接口。
- 滑块验证码图片若为隔行 PNG 或非常规格式，求解会失败，稍后重试即可
  （服务端每次发短信最多自动重试 4 张图）。
- 尚未用真实账号联调验证（开发时只做了 mock 测试），首次使用请在网页上
  完成短信登录后先看列表、再小步开关验证。

## 协议说明

- 登录：和家亲网页版 `hy.10086.cn` 滑块验证码（blockPuzzle）→ 短信验证码
  → `oauth/login/v3` 拿 `sessionId` → AndLink `loginByApp` 换 `API_KEY`。
- 设备/控制/定时：`andlink.komect.com` 的 family/devices 与 timeTask 接口，
  请求头带 `API_KEY`；失效时自动用 sessionId 重新换 key 并重试一次。

## 测试

```bash
python3 -m unittest discover -s tests -v
cd go && go vet ./... && go test ./...
```

全部为 mock 测试（假传输层），不访问真实接口、不发短信。
覆盖：AES 已知向量、滑块求解、短信登录全流程参数组装、设备过滤与解析、
控制/定时请求体、cron 生成、凭据加密落盘、HTTP 鉴权与限流。
