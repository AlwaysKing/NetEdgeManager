# 网络边界管理（NetEdgeManager）

一个带 Web 管理页面的 TCP/UDP 端口转发与反向代理工具。管理页面采用左侧导航 + 右侧内容区，包含反向代理、流量转发、转发记录、证书管理、DDNS、防护规则和配置页面。每条流量转发可以包含一个或多个端口映射，每个映射监听本机的 `0.0.0.0:<local_port>`，支持 TCP、UDP 或两者同时转发。

参考了 SVNT 的端口监听、目标连接和双向数据搬运思路，但不包含加密隧道。

## 功能

- 所有流量转发固定监听 `0.0.0.0`
- 管理页面固定监听 `0.0.0.0:<admin_port>`
- 侧栏底部提供「配置」页面，可修改管理端口、设置管理界面防护规则和访问密码，并查看或手动更新 GeoIP 数据
- 在页面中动态新增、修改、停用/启用和删除流量转发，无需重启
- 单条流量转发支持配置多个端口映射，也支持等长端口范围映射（例如 `19030-19130` 映射到 `19030-19130`）；每条映射可选择 `TCP`、`UDP` 或 `全部`
- TCP 和 UDP 可共用同一数字端口，同协议同端口仍禁止冲突；`全部` 同时占用 TCP 和 UDP，并在运行时创建两个监听
- UDP 按客户端地址和源端口维护独立上游会话，空闲 60 秒自动回收，双向统计字节数并为每个会话生成一条转发记录
- 新增后立即监听，删除后立即停止监听并关闭该流量转发当前连接
- 停用后保留流量转发并释放监听端口，启用后重新监听
- 配置、转发记录、证书配置和 ACME 账户统一持久化到 SQLite 数据库 `config.db`，进程内只打开一次数据库连接；证书文件和私钥单独保存在同目录 `certs/<证书名称>/` 下
- 反向代理：站点绑定一个或多个共享监听端口，绑定多个站点域名和可选对应证书；站点下配置多条子域名规则，每条规则可独立选择一个或多个作用域名并共用上游地址
- 子域名支持具体前缀（如 `www`）、根域名 `@` 和一级泛域名 `*`；精确规则优先，泛域名作为兜底，例如 `*.example.com` 可转发到统一 404 页面
- 子域名规则可配置「HOST重写」「X-Forwarded」和「不验证上游证书」：开启 HOST重写后转发到上游时将 `Host` 改为上游 URL 的主机名；X-Forwarded 默认开启，统一控制 `X-Forwarded-For`、`X-Forwarded-Host` 和 `X-Forwarded-Proto`，关闭后上游不会收到这三类头；「不验证上游证书」默认关闭，开启后跳过上游 HTTPS 证书校验，适合上游使用自签名证书的场景
- 站点端口决定请求是否参与该站点匹配，匹配后再按请求 Host 查找子域名规则。域名无证书时只通过 HTTP 生效；证书覆盖展开后的子域名时才能通过 HTTPS 生效，续签后自动更新 TLS 证书。启用「HTTP 自动跳转 HTTPS」后也只对确实支持 HTTPS 的匹配域名执行 `308` 跳转，无证书或证书不覆盖的域名继续正常 HTTP 代理
- 站点可启用默认 404 页面：Host 属于站点支持的域名、但没有命中任何子域名规则时返回内置 HTML 404 页面；HTTPS 连接还需要站点证书覆盖该具体 Host 才能完成 TLS 握手
- 反向代理防护：站点和子域名规则都可选择防护规则；子域名自身规则先执行，再继承执行站点规则，重复引用只执行一次；每个 HTTP 请求在转发或跳转前检查，拒绝时返回内置 HTML `403` 页面
- 反向代理访问认证：防护行为可设置为「认证」；有效 Token 可通过 `X-Access-Token`（或 `Authorization: Bearer`）Header 和 HttpOnly Cookie 提交，未认证请求跳转到同域随机验证路径，验证成功下发主域 Cookie 后返回原地址，认证专用凭据不会透传给上游
- 认证管理：以用户面板管理多个认证用户，每个用户可使用密码或 Bark 通知认证；登录页先输入用户名，再按用户配置显示密码框或 Bark 验证码框，任意认证用户验证通过后均可访问引用认证规则的站点
- 多个反向代理站点可以共用同一监听端口；共享端口支持同时接入 HTTP 和 HTTPS 连接，并根据连接首字节自动识别协议。管理端口和反向代理端口只与 TCP 流量转发端口互斥，UDP-only 映射可以使用相同数字端口；停用或删除站点/流量转发后按引用情况释放运行时端口
- 证书管理：使用 Let's Encrypt 自动申请和续签多域名 SAN 证书，支持 HTTP-01、TLS-ALPN-01、DNS-01；DNS-01 可直接引用 DDNS 模块中的供应商凭据，也可在证书里手动填写（手动填写时支持 Cloudflare、阿里云、腾讯云、DNSPod、GoDaddy、华为云 DNS 和 ACME-DNS），并支持将证书和私钥打包为 ZIP 下载
- 证书自动续签：后台定时检查到期时间，到期前自动续签，失败保留旧证书并记录错误
- DDNS：统一管理 DNS 服务商凭据，按「供应商 → 域名 → 解析记录」三层管理；支持 Cloudflare、阿里云 DNS、腾讯云 DNSPod、DNSPod、GoDaddy、华为云 DNS，支持 A、AAAA、CNAME、TXT、MX、NS、SRV、CAA 记录，A/AAAA 记录可开启动态解析，后台每 5 分钟检测本机公网 IP 并自动更新。证书通过供应商 ID 引用 DDNS 凭据，供应商改名不影响引用；创建证书时手动填写的凭据可一键保存为 DDNS 供应商并自动引用。删除被证书引用的供应商时，对应证书会因缺少 DNS 账号信息显示异常并停止自动续签
- 转发记录：流量转发连接与反向代理 HTTP 请求都会进入日志中心内存缓存，转发线程不直接写数据库；日志中心每 1 秒将所有进行中的流量、时长和最终状态合并为一个事务批量写入数据库。反向代理按每个 HTTP 请求记录方法、Host、状态码、上传/下载流量、耗时和结果，被防护拦截、认证跳转、HTTP 跳转 HTTPS 和 404 也会记录；认证页面访问单独记为「认证」类型，规则为触发认证的防护规则，目标地址为原本要访问的地址
- 日志保留策略：最近 3 个月无条件保留；超过 3 个月的记录仅在总记录数超过 100000 条时从最旧记录开始清理
- 防护规则：独立定义匹配条件与行为，没有独立启停状态；流量转发通过有序的 `protection_rule_ids` 引用，所有规则通过才放行
- 内置不可修改、不可删除的「黑名单」防护规则，可由流量转发和管理界面引用
- 限频超限后可自动加入黑名单，也支持在页面手动添加 IP；黑名单列表显示来源、封禁时间、计划时长与解封倒计时
- 匹配条件支持 IP/网段、地区（大区：中国/美国/欧洲/其他国家，中国可继续选择省/市）、内网和全部 IP
- 行为支持通过、拒绝、限制频率和认证；认证规则仅允许反向代理引用，频率限制按来源 IP 统计，所有到达该规则的尝试都计数
- GeoIP：启动时立即使用本地现有库，缺失或过期时在后台下载/更新 DB-IP Lite City 数据库为 `geoip.mmdb`；数据加载后地区条件自动生效，无可用数据时地区条件按拒绝处理
- 被防护规则拦截的连接会记录为「已拦截」，不会进入转发流程
- 每个连接独立双向透传，正确传播 TCP 半关闭
- 配置文件修改失败时自动回滚运行时变更
- 管理页面无外部资源依赖

> 管理页面默认不要求登录；配置访问密码后使用自绘登录页和 HttpOnly 会话 Cookie 验证，支持多人同时登录且互不影响。会话默认只保存在内存中，重启后需要重新登录；可在配置页勾选「是否在重启后保持登录状态」将会话持久化到 `config.db`。修改密码或管理界面防护规则后，其他会话需要重新验证。仍建议在可信网络中开放管理端口。

反向代理认证页面在侧栏「认证管理」中按用户面板管理认证用户：添加用户时只填写用户名，创建后在该用户面板的「配置认证」中分别保存密码、Bark 通知和访问 Token 有效期；Bark 地址支持发送测试通知。用户可以同时启用密码和 Bark 通知：密码只保存 PBKDF2 哈希；Bark 通知使用 POST JSON 发送，设备地址 `<Bark地址>/<设备Key>` 会请求 `<Bark地址>/push` 并在 JSON 中携带 `device_key/title/body`，根地址则直接向配置地址 POST `title/body`。验证码为一次性 4 位数字，1 分钟过期，30 秒发送冷却，最多尝试 5 次。

认证管理页提供「测试验证页」按钮，会在新标签页打开与真实访问认证完全一致的验证流程；区别仅是验证通过后停留在当前页显示「验证通过」，不签发 Cookie、不跳转原地址。

验证页面每次使用随机同源路径，5 分钟后失效且验证成功后立即作废。用户名查找步骤无论用户是否存在都返回成功，并始终至少提供密码验证选项；只有启用 Bark 的用户才额外提供 Bark 选项，不泄露密码哈希或 Bark 地址。最终提交密码或不存在的用户名时统一返回验证失败。验证成功后签发与用户绑定的访问 Token，默认写入当前可注册主域的 HttpOnly Cookie，HTTPS 请求同时设置 `Secure`。修改或删除用户会立即使该用户已签发的 Token 失效。旧版全局认证密码不会自动迁移，新版本必须配置认证用户。网络边界管理会在转发给业务上游前移除自身接受过的认证 Header 和 Cookie，避免访问 Token 泄漏给上游应用。

## 配置

程序启动时会初始化 `-config` 指定的 SQLite 数据库（默认 `config.db`）；数据库不存在时自动创建默认配置。若数据库尚无配置且同目录存在旧版 `config.json`，会先校验并迁移到数据库，再把旧文件重命名为 `config.json.bak`：

```json
{
  "admin_port": 9090,
  "rules": [],
  "protection_rules": []
}
```

配置内容保存在 `config.db` 的 `app_config` 表中，结构仍与下方 JSON 一致。如果旧版 `config.json` 无效或字段校验失败，程序会报错退出，不会覆盖原文件。`config.example.json` 保留了带示例规则的模板，可按需参考。

证书配置和 ACME 账户分别保存在 `config.db` 的 `certificates`、`acme_accounts` 表中；反向代理站点和子域名规则分别保存在 `reverse_proxy_sites`、`reverse_proxy_rules` 表中。旧版 `certificates.json` 和 `acme/accounts` 会在启动时自动迁移并清理。证书文件仍保存在同目录的 `certs/` 下。

- `admin_port`：管理页面端口，程序固定监听 `0.0.0.0:<admin_port>`；可在侧栏底部「配置」页面修改，重启后生效。
- `admin_protection_rule_ids`：管理界面按顺序引用的防护规则 ID；新会话或登录尝试时检查。
- `admin_password_hash`：管理界面访问密码的加盐 PBKDF2-SHA256 哈希，由配置页面自动生成，不保存明文密码。
- `persistent_sessions`：是否在重启后保持登录状态；开启后管理会话保存到 `config.db` 的 `admin_sessions` 表。
- `id`：流量转发标识，省略时自动分配；管理接口按 ID 操作。
- `name`：流量转发名称，可省略，默认使用首个映射生成名称。
- `mappings`：至少包含一个端口映射，单条流量转发中的多个映射共享名称、启停状态和防护规则引用：
  - `protocol`：转发协议，可选 `tcp`、`udp` 或 `all`，省略时默认 `tcp`；`all` 会同时创建 TCP 和 UDP 监听。
  - `local_port`：本地起始端口，程序固定监听 `0.0.0.0:<local_port>`。
  - `local_port_end`：本地结束端口，可省略；填写后表示包含首尾端口的端口范围。
  - `target_host`：目标主机，可以是 IP 或域名。
  - `target_port`：目标起始端口。
  - `target_port_end`：目标结束端口，可省略；填写后表示目标端口范围。
- 本地端口范围与目标端口范围必须等长，单个范围最多 1024 个端口，并按偏移一一映射。
- `disabled`：是否停用，可省略，默认 `false`（启用）。
- `protection_rule_ids`：按匹配顺序引用防护规则 ID，可省略或为空数组（不启用防护）。
- `rules` 可以为空；在管理页面新增流量转发后会自动写入 `config.db`。
- `protection_rules`：防护规则列表，可以为空。
- 同一流量转发或不同流量转发展开后，同一协议下的本地端口不能重复；TCP 和 UDP 可以共用同一数字端口。TCP 映射不能与 `admin_port` 或反向代理站点端口相同，UDP-only 映射不受这些 TCP 端口占用限制。
- 旧版单映射格式 `local_port` + `target` 仍会自动转换并兼容加载，保存时会统一写为 `mappings`。
- `mappings` 不能与旧版 `local_port` / `target` 字段同时设置。

防护规则与引用示例：

```json
{
  "rules": [
    {
      "id": 1,
      "name": "SSH",
      "mappings": [
        {
          "local_port": 2222,
          "target_host": "192.168.1.10",
          "target_port": 22
        },
        {
          "local_port": 19030,
          "local_port_end": 19032,
          "target_host": "192.168.1.10",
          "target_port": 20000,
          "target_port_end": 20002
        }
      ],
      "disabled": false,
      "protection_rule_ids": [1, 2, 3]
    }
  ],
  "protection_rules": [
    {
      "id": 1,
      "name": "只允许中国大陆和内网",
      "conditions": [
        {"type": "region", "value": "CN"},
        {"type": "private"}
      ],
      "on_match": {"behavior": "pass"},
      "on_miss": {"behavior": "deny"}
    },
    {
      "id": 2,
      "name": "拒绝办公网",
      "conditions": [
        {"type": "ip", "value": "192.168.1.0/24"}
      ],
      "on_match": {"behavior": "deny"},
      "on_miss": {"behavior": "pass"}
    },
    {
      "id": 3,
      "name": "访问频率限制",
      "conditions": [{"type": "all"}],
      "on_match": {
        "behavior": "rate_limit",
        "rate_limit": {"window_seconds": 60, "max_attempts": 10}
      },
      "on_miss": {"behavior": "pass"}
    }
  ]
}
```

- `id`：规则标识，省略时自动分配。
- `conditions`：至少一个匹配条件；同一条规则内多个条件按 OR 处理，任意一个命中即算命中：
  - `ip`：单个 IP 或 CIDR，例如 `192.168.1.10`、`192.168.1.0/24`，单 IP 规范化为 `/32` 或 `/128`。
  - `region`：地区条件，配置值仍保存为 `CN`、`US`、`EU`、`OTHER` 或 `CN:GD`、`CN:GD:深圳市`：
    - `CN`：大区“中国”，包含 GeoIP 的 `CN`、`HK`、`MO`、`TW` 地区码；可继续精确到省级和市级（省市下拉覆盖大陆 31 个省级行政区及地级市/自治州/盟）。
    - `US`：大区“美国”。
    - `EU`：大区“欧洲”，按 GeoIP 的大洲码 `EU` 匹配。
    - `OTHER`：大区“其他国家”，不包含中国、美国、欧洲。
    - DB-IP City Lite 的省级名称会自动映射为中国省级 ISO 代码（如 `Guangdong` ↔ `GD`）；中文城市名通过拼音匹配 GeoIP 城市名，同时兼容英文城市名。
  - `private`：内网、回环、链路本地、未指定地址及 `100.64.0.0/10`，不需要 `value`。
  - `all`：全部 IP，不需要 `value`。
- `on_match` / `on_miss`：条件命中或未命中时执行的行为，`behavior` 支持：
  - `pass`：本规则通过，继续执行后续防护规则。
  - `deny`：立即拒绝当前连接，不再执行后续防护规则。
  - `rate_limit`：按来源 IP 在时间窗口中计数，`window_seconds` 范围 `1` 到 `2592000`，`max_attempts` 范围 `1` 到 `100000`；超过限制时拒绝，否则通过并继续后续规则。可增加 `auto_blacklist`，超限时把来源 IP 加入动态黑名单，`duration_seconds` 范围 `0` 到 `2592000`，其中 `0` 表示永久。
- 流量转发按每个到达规则的连接尝试计数，反向代理按每个 HTTP 请求计数，包括被拒绝的尝试；计数保存在内存中，重启或修改防护规则后清零。
- 动态黑名单（包括手动添加和自动拉黑）只保存在内存中，重启后清空；修改对应防护规则会清除该规则产生的自动黑名单。内置「黑名单」规则固定使用 ID `0`，命中任意动态黑名单时拒绝，否则通过。
- 「黑名单」规则显示在防护规则列表中，但不能修改或删除；它和普通防护规则一样，需要在流量转发、反向代理或管理界面防护规则中引用、排序后才会生效。
- 流量转发按 `protection_rule_ids` 的顺序逐条执行，任一规则拒绝立即拦截，全部通过才放行；未引用任何防护规则时直接放行。
- 反向代理的每个 HTTP 请求按“子域名自身规则 → 继承站点规则”的顺序执行防护，重复规则只执行一次；拒绝或限频超限时返回内置 HTML `403` 页面，全部通过后才继续跳转、404 判断或转发。
- 防护规则没有独立启停状态；是否生效完全取决于哪些流量转发、反向代理站点或子域名规则引用它。未被引用时显示为「未引用」，防护规则页的「引用情况」列显示正在引用它的配置。
- 被流量转发或反向代理引用的防护规则不能直接删除，需要先移除引用。
- 修改防护规则属性对新的流量转发连接和后续 HTTP 请求生效；在流量转发属性中调整引用或顺序会重启该流量转发并关闭当前连接。

## GeoIP 城市数据库

- 程序启动时在 `config.db` 同目录查找 `geoip.mmdb`。
- 启动只同步打开现有数据库，不会等待网络下载；文件不存在、损坏或构建时间超过约 32 天时，在后台从 DB-IP Lite City 下载当前月份数据库，当前月份未发布时回退上个月：
  `https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz`
- 配置页面显示当前数据库类型和构建版本，可点击「更新数据」立即重新下载并热替换地区查询器。
- 下载内容解压后先校验为 City 级 mmdb，再原子替换 `geoip.mmdb`；校验失败不会破坏已有文件。
- 数据库在后台下载完成或手动更新后会立即热替换查询器，地区 IP 校验动态生效，无需重启，也不影响现有连接。
- 没有可用数据库时，程序仍正常启动和转发；访问命中地区条件时因无法校验而直接拒绝。其他不依赖 GeoIP 的 IP、内网、黑名单和频率限制条件不受影响。
- 后台下载失败时：存在有效旧库则继续使用旧库；没有可用数据库则记录警告并保持地区条件拒绝访问，可在配置页面手动重试更新。
- 也可以手动将 City 级 `geoip.mmdb`（DB-IP City、MaxMind GeoLite2-City 等）放到该路径。
- 地区数据源署名：`IP Geolocation by DB-IP`（<https://db-ip.com>）。`geoip.mmdb` 不入库，已加入 `.gitignore`。

## 构建与运行

```bash
go build -o bin/netedgemanager ./cmd/netedgemanager
./bin/netedgemanager -config config.db
```

也可以直接运行：

```bash
go run ./cmd/netedgemanager -config config.db
```

启动后，在另一台设备或本机浏览器访问：

```text
http://<运行网络边界管理的设备 IP>:<admin_port>
```

例如管理端口为 `9090` 时，访问 `http://192.168.1.5:9090`。设置访问密码后需要先登录。

页面操作：

- 左侧导航切换「反向代理」「流量转发」「转发记录」「证书管理」「防护规则」。
- 反向代理页采用左右布局：左侧显示站点列表、监听端口、站点域名、各域名关联规则数量和状态；右侧显示当前站点的端口、域名/证书、HTTP 跳转和站点防护规则，以及该站点下的子域名规则。多个站点可以监听同一端口。
- 站点卡片名称右侧的竖向菜单提供编辑、启用/暂停和删除操作。
- 添加站点时只配置监听端口、站点域名/可选证书、HTTP 跳转、默认 404 页面和站点防护规则，不再填写上游地址。站点启用 HTTP 自动跳转 HTTPS 时需要同时配置 HTTP 和 HTTPS 监听端口；无证书域名只通过 HTTP 生效。
- 添加子域名规则时填写子域名前缀、勾选一个或多个作用域名、填写上游地址和子域名自身防护规则，并可勾选「不验证上游证书」；新增规则默认勾选站点当前全部域名。
- 规则表显示子域名、作用域名、上游、重写 Host 标记、生效防护顺序和状态。子域名自身防护规则排在站点继承规则之前，重复防护规则只执行一次。
- 同一站点内相同展开域名不能配置重复规则；删除站点域名时会自动从全部子域名规则作用域中剔除，若某条规则因此没有剩余作用域名，则改为应用到站点剩余全部域名。若站点已占用 80/443，HTTP-01 或 TLS-ALPN-01 证书校验会产生端口冲突，建议使用 DNS-01。
- 证书管理页：添加证书域名、邮箱和校验方式，保存后自动开始申请；后台自动续签，可手动申请/续签、编辑、删除，并打包下载证书和私钥。
- 使用 ACME-DNS 时填写 API URL、username、password、fulldomain 和 subdomain，并在主域名 DNS 中保留 `_acme-challenge` CNAME。
- 侧栏最下方「配置」：修改管理端口、选择并排序管理界面防护规则、设置或清除访问密码；还可以查看 GeoIP 当前版本并手动更新。
- 流量转发页：点击「添加」新增流量转发，条目上可「属性」「停用/启用」「删除」。添加或编辑时可在弹窗中动态添加多个映射；每条映射选择 `TCP`、`UDP` 或 `全部`，本地端口和目标端口各使用一个输入框，可填写 `8080` 或 `8080-8090` 表示单端口或范围映射。
- 流量转发列表的「映射」列以 `协议 本地端口 → 目标地址:端口` 展示，超过 2 条时折叠为 `+N`，悬停可查看全部映射。
- 流量转发列表的「防护规则」列显示引用的防护规则名称，超过 2 条时折叠为 `+N`，悬停可查看完整顺序列表。
- 转发记录页：查看持久化的 TCP/UDP 流量转发连接和反向代理 HTTP 请求记录，显示协议并支持按关键词搜索，远端地址后方显示归属地徽标（局域网绿色、国内蓝色、国外红色、未知灰色），可按关键词、类型、状态和规则过滤，支持每页 10/20/50/100 条后端分页；页面不会自动刷新，可手动刷新或清空全部记录。
- 防护规则页：添加/删除匹配条件（IP/网段、地区、内网、全部 IP）。选择「地区」时使用下拉框选择大区（中国、美国、欧洲、其他国家）；选择中国后才显示省份和城市下拉。分别配置「匹配时行为」和「未匹配时行为」（通过、拒绝、限制频率）；限制频率时填写时间窗口和次数。表格「引用情况」列显示使用该规则的流量转发。
- 黑名单列表页：点击面板右上方「添加」打开弹窗，填写 IP 和封禁时长（支持永久），并可查看当前黑名单、倒计时及手动解除。
- 流量转发页：点击「添加」或「属性」，在弹窗中选择并排序该流量转发引用的防护规则。

按 `Ctrl+C` 或发送 `SIGTERM` 会先关闭管理服务，再停止全部反向代理站点、流量转发和活动连接。

## 管理 API

管理页面使用以下同源 API，也可以直接调用：

- `GET /api/settings`：读取管理端口、管理防护规则、密码启用状态、配置路径和 GeoIP 版本
- `PATCH /api/settings`：按需修改 `admin_port`、`admin_protection_rule_ids`、`persistent_sessions`、`new_password`、`old_password` 或 `clear_admin_password`
- `GET /api/session`：读取当前管理会话和密码启用状态
- `POST /api/login`：使用访问密码登录
- `POST /api/logout`：退出管理会话
- `POST /api/geoip/update`：强制下载并替换当前 GeoIP 城市数据库
- `GET /api/rules`：读取当前流量转发
- `POST /api/rules`：新增并立即启动流量转发
- `PATCH /api/rules/<id>`：修改流量转发属性、全部映射或启停状态
- `DELETE /api/rules/<id>`：停止并删除流量转发
- `GET /api/records`：分页读取转发记录（最新在前），支持 `page`、`page_size`、`keyword`、`kind`、`result`、`rule` 参数，返回记录列表、总数以及流量转发/反向代理规则筛选项
- `DELETE /api/records`：清空转发记录
- `GET /api/certificates`：读取证书配置、状态和到期时间
- `POST /api/certificates`：新增证书配置并开始申请
- `PATCH /api/certificates/<id>`：修改证书配置，必要时重新申请
- `DELETE /api/certificates/<id>`：删除证书配置及本地证书文件
- `POST /api/certificates/<id>/issue`：立即申请或续签指定证书
- `GET /api/certificates/<id>/download`：下载包含 `fullchain.pem` 和 `privkey.pem` 的 ZIP 压缩包
- `GET /api/certificates/dns-providers`：读取可用的 DNS-01 服务商及凭据字段
- `GET /api/ddns/provider-types`：读取 DDNS 支持的 DNS 服务商及凭据字段
- `GET /api/ddns/providers`：读取 DDNS 供应商及其同步到的域名
- `POST /api/ddns/providers`：新增 DDNS 供应商凭据
- `PATCH /api/ddns/providers/<id>`：修改 DDNS 供应商名称、类型或凭据
- `DELETE /api/ddns/providers/<id>`：删除本地 DDNS 供应商及其域名、动态解析配置
- `POST /api/ddns/providers/<id>/sync`：从供应商同步托管域名
- `GET /api/ddns/domains/<domain_id>/records`：读取域名下的解析记录
- `POST /api/ddns/domains/<domain_id>/records`：新增解析记录
- `PUT /api/ddns/domains/<domain_id>/records/<record_id>`：修改解析记录
- `DELETE /api/ddns/domains/<domain_id>/records/<record_id>`：删除解析记录
- `POST /api/ddns/domains/<domain_id>/records/<record_id>/sync`：立即把动态解析记录更新为当前公网 IP
- `GET /api/ddns/public-ip`：读取当前探测到的公网 IPv4/IPv6 地址
- `GET /api/reverse-proxies`：读取反向代理站点、监听端口、域名绑定和运行状态
- `POST /api/reverse-proxies`：新增并启动反向代理站点
- `PATCH /api/reverse-proxies/<id>`：修改站点配置或启停状态
- `DELETE /api/reverse-proxies/<id>`：停止并删除反向代理站点
- `GET /api/reverse-proxies/<id>/rules`：读取站点下的子域名规则
- `POST /api/reverse-proxies/<id>/rules`：新增子域名规则
- `PATCH /api/reverse-proxies/<id>/rules/<rule_id>`：修改或启停子域名规则
- `DELETE /api/reverse-proxies/<id>/rules/<rule_id>`：删除子域名规则
- `GET /api/blacklist`：读取当前黑名单
- `POST /api/blacklist`：手动添加 IP 黑名单，支持临时时长或永久封禁
- `DELETE /api/blacklist`：按 `rule_id` 和 `ip` 手动解除一条黑名单
- `GET /api/protection-rules`：读取防护规则
- `POST /api/protection-rules`：新增防护规则
- `PATCH /api/protection-rules/<id>`：修改防护规则属性
- `DELETE /api/protection-rules/<id>`：删除防护规则

新增流量转发示例：

```bash
curl -X POST http://127.0.0.1:9090/api/rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"Web","mappings":[{"protocol":"tcp","local_port":8080,"target_host":"192.168.1.10","target_port":80},{"protocol":"udp","local_port":5353,"target_host":"192.168.1.10","target_port":5353}]}'
```

修改流量转发或切换启停状态示例：

```bash
curl -X PATCH http://127.0.0.1:9090/api/rules/1 \
  -H 'Content-Type: application/json' \
  -d '{"disabled":true}'

curl -X PATCH http://127.0.0.1:9090/api/rules/1 \
  -H 'Content-Type: application/json' \
  -d '{"name":"Web2","mappings":[{"local_port":8080,"target_host":"192.168.1.11","target_port":80}]}'
```

`PATCH` 支持 `name`、`mappings`、`disabled`、`protection_rule_ids` 字段，可只传需要修改的字段；长期兼容的单映射规则也支持旧版 `local_port`、`target` 字段（不能与 `mappings` 同时传入）。映射的 `protocol` 可为 `tcp`、`udp` 或 `all`，省略时默认 `tcp`。修改已启用的流量转发会重新监听并关闭当前连接。

为流量转发设置有序的防护规则引用：

```bash
curl -X PATCH http://127.0.0.1:9090/api/rules/1 \
  -H 'Content-Type: application/json' \
  -d '{"protection_rule_ids":[2,1,3]}'
```

新增反向代理站点示例：

```bash
curl -X POST http://127.0.0.1:9090/api/reverse-proxies \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "博客",
    "listeners": [
      {"port": 80, "protocol": "http"},
      {"port": 443, "protocol": "https"}
    ],
    "domains": [
      {"domain": "cnsinda.com", "certificate_id": 1},
      {"domain": "shenx.com", "certificate_id": 1}
    ],
    "protection_rule_ids": [0],
    "redirect_http_to_https": true,
    "not_found_page_enabled": true
  }'
```

在站点下新增一条共用规则，并配置泛域名兜底：

```bash
curl -X POST http://127.0.0.1:9090/api/reverse-proxies/1/rules \
  -H 'Content-Type: application/json' \
  -d '{
    "subdomain": "www",
    "domains": ["cnsinda.com", "shenx.com"],
    "upstream": "http://127.0.0.1:3000",
    "protection_rule_ids": [2]
  }'

curl -X POST http://127.0.0.1:9090/api/reverse-proxies/1/rules \
  -H 'Content-Type: application/json' \
  -d '{
    "subdomain": "*",
    "domains": ["shenx.com"],
    "upstream": "http://127.0.0.1:4000"
  }'
```

多个反向代理站点可以共用 `listeners[].port`，同一端口可同时承载 HTTP 和 HTTPS 站点；监听器会按 HTTP 方法首字节或 TLS ClientHello 首字节识别协议。域名冲突只会在“相同端口 + 相同协议”下检查，因此同一端口和同一域名可以分别交给 HTTP 站点与 HTTPS 站点。管理端口和流量转发端口仍不能与反向代理共享。站点域名只填写基础域名，证书可以是精确域名或泛域名，也可以不绑定证书；规则中的 `subdomain` 只填写前缀、`@` 或 `*`，`domains` 选择该规则应用的一个或多个站点域名，省略时默认使用站点全部域名，`rewrite_host` 控制是否将上游 `Host` 替换为上游 URL 的主机名，`x_forwarded` 控制是否向上游传递三类 `X-Forwarded-*` 头且默认开启，`insecure_skip_verify` 控制是否跳过上游 HTTPS 证书校验且默认关闭。某个展开域名只有被所属站点域名的证书覆盖时才支持 HTTPS，否则仅可通过 HTTP 访问；HTTP 自动跳转也只对支持 HTTPS 的匹配规则生效。无证书规则仍可保存，但在 HTTPS 连接上无法完成 TLS 握手。启用 `not_found_page_enabled` 后，Host 属于站点域名但没有命中规则时返回默认 HTML 404；HTTPS 请求还必须由对应证书覆盖该 Host。`*.example.com` 只匹配一级子域名，不包含根域名 `example.com`。仅修改站点启停状态时可提交 `{"disabled":true}`。

新增防护规则示例：

```bash
curl -X POST http://127.0.0.1:9090/api/protection-rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"只允许中国大陆","conditions":[{"type":"region","value":"CN"},{"type":"private"}],"on_match":{"behavior":"pass"},"on_miss":{"behavior":"deny"}}'

curl -X POST http://127.0.0.1:9090/api/protection-rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"频率限制","conditions":[{"type":"all"}],"on_match":{"behavior":"rate_limit","rate_limit":{"window_seconds":60,"max_attempts":10}},"on_miss":{"behavior":"pass"}}'
```

删除被流量转发、反向代理站点或反向代理子域名规则引用的防护规则会返回 `409`，需先移除引用。删除正被反向代理站点使用的证书同样会返回 `409`。

## 测试

```bash
go test ./...
```

测试覆盖配置校验、真实 TCP/UDP 转发、`全部` 协议同时监听、同端口协议隔离、UDP 会话回收与防护拦截、TCP 半关闭、动态增删改和启停、反向代理站点/子域名规则、多域名共用规则、泛域名兜底、默认 HTTP/HTTPS 404 页面、内置 403 页面、证书覆盖、防护规则继承与服务端 `403`、共享端口混合 HTTP/HTTPS 协议识别、跨站点同协议域名冲突、外部端口排他、频率限制、GeoIP 下载校验、流量转发与反向代理请求记录统计、管理 API 和配置持久化。
