# SMSC 服务与内部网关接口 v1.0.0

生产代码入口为 `cmd/smscd/`。程序启动后由 `internal/server` 装配服务、PostgreSQL 事务和 HTTP 监听。Python 3.11+ 工具用于网关契约模拟。

| 代码入口 | 职责 |
|---|---|
| `internal/httpapi` | 校验 mTLS 身份及 v1 字段，执行并发准入，将五类请求转换成各自的业务命令，映射 HTTP 结果并记录指标。 |
| `internal/smsc` | 处理提交、领取、回报、可达性及对账。一次操作通过 UnitOfWork 使用同一个 Repository。Attempt.Apply 根据租约和协议证据决定状态变化，可在无数据库环境单测。 |
| `internal/postgres` | 实现事务接口，维护路由、领取锁、幂等记录、事件、到期处理与报告原子写入。schema.sql 随此包嵌入制品。 |
| `internal/config` | 在启动时校验站点身份、归属、定时器、连接预算和路由导入参数。 |

## 构建和启动

```sh
go test ./...
go build -trimpath -o smscd ./cmd/smscd
```

使用独占的 PostgreSQL 数据库或 schema。首版已验 PostgreSQL 18.7，迁移版本为 1，进程启动时以事务和迁移锁更新库表。设置环境变量 SMSC_DATABASE_URL，指向该库及专用身份，跨主机连接配置服务端校验。将 config.example.json 复制为 smsc.json，设置监听、中心证书、私钥和网关 CA，并将例示号码换成站点实际签约。服务器证书覆盖网关访问使用的 DNS 名称；客户端证书的 URI SAN 为 urn:smsc:gateway: 加配置中的逻辑网关 ID。

```sh
./smscd -config smsc.json -provision-routes
./smscd -config smsc.json
```

第一条命令用 PostgreSQL COPY 和单个事务导入所列号码的网关许可与优先顺序，可重复执行。未列入的旧路由继续生效。服务实例可省略 Subscribers，运行时通过库表查询路由。各副本连接同一权威库，使用一致的网关、归属与定时器配置；数据库总连接预算应包含各副本 DBConnections、导入与运维连接。测试库的 Unix socket 与站点连接配置分别管理。

## 调度与运行观测

待投索引按归属、网关、到期时刻、消息标识排列，实际负载存一份。领取用行锁与 SKIP LOCKED 并发选取。已注册网关优先，同状态按号码配置的网关顺序选择；有效注销排除该网关。一次领取绑定一个执行者，在途回执未知时继续在原执行者上核对。中心以 RP 结果推进终态。请求状态报告的消息在同一事务生成独立 TP-STATUS-REPORT，报告本身按普通 MT 流程领取、确认及过期。

每实例限制请求和数据库并发，领取最多占一半的数据库连接预算；过载返回 503 和 Retry-After。空轮询返回 204 和 Retry-After，网关遵守退避建议并加抖动。每个不同 claimId 的空回执也会持久化，以保证重放一致；候选运营须据轮询率规划存储与去重窗口。MetricsListen 可选，回环地址的 /metrics 输出按操作统计的时延直方图、错误、限流、空轮询和池等待。队列积压可按 smsc_ready 的 home、gateway、最早 due 汇总；双域候选会各占一行，消息总量按消息 ID 核账。

接入事件的长期审计与去重保留期、跨库分片、生产高可用和站点性能目标需要独立验收。当前实现将数据库事务作为持久受理边界。站点应配置所需的 WAL 同步和备份策略。

## 契约模拟与集成测试

TPDU 和投递状态单元测试位于 `internal/smsc`。在隔离环境中设置 SMSC_TEST_DSN（lib/pq 键值连接串）和 SMSC_TEST_BINARY（刚构建的 smscd 绝对路径），再运行 `go test -v -count=1 ./...`。命令入口的双进程集成测试创建专属 schema，成功后释放，失败时保留供核账。

Python 契约测试集中在 `tests/contract/`，临时证书由 PATH 中的 OpenSSL 生成。从 SMSC 仓库根目录可以直接运行源码，也可以打包给网关项目：

```sh
python -m pip install -r tests/contract/requirements.txt
python tests/contract
python tests/contract/build.py smsc-contract.pyz
python smsc-contract.pyz --sender smsf-88 --target ip-sm-gw-88
```

contract/openapi.yaml 定义请求、响应、认证和路径。contract/examples.json 是可重放的 IMS 主发、NAS 被叫完整会话。contract/vectors.json 保留旧版 ISC 和 NAS 协议测试中的 GSM7、UCS2 两段 UDH、RP-ACK、内存满和恢复样例。测试重新构造 MT TPDU 并比较字节。单次启动在回环地址上运行 HTTPS，验证五组公开样例，再以两个独立证书运行四种发送与投递组合。

## 连接与权限

HTTPS，首版双方支持 HTTP/1.1，JSON 使用 UTF-8。客户端验证服务器证书和主机名；中心以受信客户端证书的 URI SAN 映射稳定 gatewayId、可操作的 homePlmn、域与权限。工作线程共用逻辑网关身份和持久事务记录。注册通知的来源、提交去重及领取队列的所有者均从证书取值。正式站点配置证书授权表。模拟证书只授权 46088。

地址保留数字、TON 和 NPI，提交身份由网关按可信 ISC/签约或 NAS 安全上下文核实。SC 地址独立校验。TPDU 以小写偶数长度十六进制传输，排除 CP、RP、SIP 外壳。时间为带时区的 RFC 3339；样例使用 UTC。ID 为区分大小写的不透明字符串。调用方忽略未知响应扩展字段，发送端仅使用协商版本的请求字段。删除字段、改变幂等范围、阶段含义或引入旧端无法解释的动作需升主版本并行迁移。

## 五项操作

所有操作使用 POST /v1/{homePlmn}/，正文只在 TLS 内传送。网关和中心都应避免在普通访问日志写入请求体。

| 资源 | 网关行为 | 中心承诺 |
|---|---|---|
| submissions | 将持久提交键绑定到已认证发送者和一次独立提交。重传复用原键；另发同一正文生成新键。 | 从 TP-SUBMIT 解析目的、有效期、编码、分片与 TP-SRR。以归属、证书身份、发送地址及提交键去重。比较完整规范化请求，原子写入消息、去重和待投任务后返回 200、稳定 messageId、acceptedAt；用该中心时间构造 SCTS。 |
| claims | 使用一次轮询的稳定 claimId，同一轮响应丢失时重放；204 后下次轮询使用新键。 | 只发给路由选定的逻辑网关。200 含 roundId、attemptId、执行者、域、MT TPDU、收件人、SC、有效期和版本化租约。重复领取返回原响应，包括 204。 |
| results | 实际下发前持久绑定 attemptId、transactionId、收件人与协议事务；用稳定 eventId 回报阶段、发生时间及原因。网关先核对 RP 引用和事务，IMS 还核对 In-Reply-To；NAS 核对 UE 与 CP/RP 事务。 | 按归属、网关及 eventId 去重。完全重复返回 duplicate，同键不同请求返回 409。保留迟到、乱序事件，终态不可逆。返回 applied 或 recorded 表示本次写入的作用。 |
| reachability | 每个归属、来源、用户和域持久维护单调 version，报告注册、注销、未知或内存恢复及有效期限。 | 旧版本仅留痕，同版本相同内容可重放，冲突 409。到期视为未知。有效的新状态只影响后续选路和可唤醒队列；已下发事务继续使用原关联。 |
| lookup | 按消息、尝试或原发送者加提交键查询。 | 返回受理时间、状态、各轮尝试、协议阶段/原因和报告关联。提交者和已分配网关可核账；其余请求隐藏资源存在性。返回的数据省略号码、正文和原始事务内容。 |

## 租约、重投与错误

首次 dispatch 只授权一次。网关须在 leaseUntil、expiresAt 前检查本地持久事务；已经发过或无法排除下发时不能再次下发。租约超时，中心按同一逻辑网关和 attemptId 提升 version，返回 reconcile。接管者从持久事务和终端凭据核对，确认原 RP 结果后用新事件键和当前版本回报；有确证从未下发才可报 not_sent。旧版本回执可供核对，不能更新当前状态。超过消息有效期停止新下发，在途尝试仍允许查证。测试租约 30 秒，服务端时钟决定有效期。网关需给传输与时钟偏差留余量。

SIP 2xx、HTTP 2xx、CP-ACK 只推进传输阶段。匹配的终端 RP-ACK 完成本次 MT。RP-ERROR 保留原 cause；沿用基线，1、8、10、21、28、29、50、69、95、96、97、98、99、111 为永久失败；22 暂停待内存恢复，其余交中心做限时重试。未知结果保留在途关联，禁止自动换域。明确未下发或可重试失败才允许新轮次；终态与请求的状态报告在中心同一事务落库，只生成一个报告关联。

| 返回 | 调用方处置 |
|---|---|
| TLS 握手拒绝 / 403 forbidden | 修复证书、归属、域或发送者授权。拒绝受理。 |
| 400 invalid_request | 修正结构或编码。内部接口错误不能作为终端投递凭据。 |
| 404 not_found | 核对归属、分配及标识；禁止据此另建业务。 |
| 409 key_conflict / transaction_conflict / stale_lease | 对账已有提交、投递或事件。旧租约转入核对，不改键盲发。 |
| 422 invalid_sc / invalid_tpdu / unsupported | 由主发网关按基线分别映射 RP 原因 1、96、69；若协议解析有更具体原因，在网关保留它。 |
| 超时 / 503 temporarily_unavailable | 结果可能已持久化。用相同操作键和参数重放或先对账；取得持久受理结果后才发主发成功回执。 |

去重至少覆盖消息有效期、在途查证及迟到回执窗口。候选冻结前确定具体保留时长、生产租约、重试间隔及结果未知的人工收敛办法。内存测试模型只管理一个归属、静态路由和数字地址 GSM7/UCS2 样例；模仿时钟与输入范围便于两端重放。
