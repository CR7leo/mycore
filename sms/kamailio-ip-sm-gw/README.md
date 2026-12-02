# Kamailio IP-SM-GW

本项目使用 Kamailio 6.0.6 处理 ISC 上的 SIP/RP，Go 进程 gwbridge 通过 mTLS 访问 SMSC v1。网关独占 PostgreSQL 数据库，可与 SMSC 共用 PostgreSQL 实例。数据库保存 SIP 重放键、注册版本、原发送者回执、RP 引用、投递尝试和待回报事件。中心保存业务消息、长期重投和状态报告。

网关 schema v2 保存原始 CSeq，并增加主发受理开关 gw_admission。关闭后，新 MO 收到 503；已知提交键继续返回原结果，终端回执继续关联。gwbridge 初始化时在事务中检查归属与网关身份并升级 v1 库。升级前已有的输入缺失 CSeq 时保留 NULL，回退工具会指出这些缺少原事务证据的记录。v1 的 gwbridge 只能配套 v1 网关库。

## 构建与配置

在仓库根目录运行：

```sh
go vet ./...
python3 tools/build.py ip-sm-gw.tar
```

默认制品为 Linux amd64，包含 usr/local/bin/gwbridge 和 etc/kamailio/ims-sms/。Python 用于打包和测试。运行环境使用 Kamailio 6.0.6、app_lua、sqlops、db_postgres、rtimer、tm、uac 模块，以及网关专用 PostgreSQL。已测试的 Kamailio 镜像 ID 为 sha256:f28489656ff0df0a3ee387f3b1b339535339f44a722bf289e88f75a6dc6e835f。

1. 从 config/gateway.example.json 生成受限配置，例如 /etc/ip-sm-gw/gateway.json。CentreURL 填中心的 HTTPS 源地址。证书由中心授权，URI SAN 为 urn:smsc:gateway: 加 Gateway。每副本使用不同 Instance，副本间一致使用 Home、Gateway、SCNumber 和 CallDomain。
2. 在 site.lua 配置本归属、逻辑网关 SIP URI、可信 S-CSCF 源 IP 与归属 realm、用户 SIP 身份、MO/MT 短信许可和用于下行的 S-CSCF。示例使用回环地址和测试号码。受理前按可信对端、域、PAI、签约和 MIME 校验。投递使用 no-fork 和要求 +g.3gpp.smsip 的 Accept-Contact。当前接口配置采用国际数字地址 TON=1、NPI=1。
3. 准备网关专用数据库身份，在 gwbridge 的环境中提供 GW_DATABASE_URL。用仅供 Kamailio 服务账户读取的 /etc/kamailio/ims-sms/gateway-db.cfg 设置 sqlops 连接。Kamailio 驱动名为 postgres，格式如下。两进程连接同一网关数据库和 schema；SMSC 使用另一数据库和凭据。按站点要求配置数据库传输保护及访问控制。

```text
#!define GW_DB "gw=>postgres://USER:PASSWORD@DBHOST:5432/GATEWAY_DB"
```

4. 中心导入号码路由并授权网关后，初始化网关数据库。分别监督 Kamailio 与 gwbridge，任一副本重启均继续使用原库。

```sh
gwbridge -config /etc/ip-sm-gw/gateway.json -init-db
gwbridge -config /etc/ip-sm-gw/gateway.json
# 在 Kamailio 服务单元中运行，参数为本机 ISC 地址
sh /etc/kamailio/ims-sms/start-as.sh 127.0.0.1
```

## 投递、接管与并发

- 收到合法主发 MESSAGE 后，网关原子保存按归属、已认证号码、Call-ID、CSeq 计算的稳定提交键和工作项，随后返回 SIP 202。中心持久受理后，网关使用中心时间戳形成 RP-ACK。中心不可达时保留工作项，同键重放继续处理原提交。冲突内容返回 400。第三方 REGISTER、注销与 RP-SMMA 经持久版本更新中心，重复或同 Call-ID 的旧 CSeq 不回退状态。
- 网关领取 MT 后，先持久保存消息 ID、attemptId、租约版本、接收者、RP 引用和下行 Call-ID。多个 Kamailio 副本用 SKIP LOCKED 领取可以实际发送的事务。发送意图落库后遇故障，接任者使用原关联查证；已发且没有终端凭据时回报 unknown。支持有 In-Reply-To 的精确回执。缺少该头时只在收件人及 RP 引用仍对应首次分配时接受；已复用的引用需要原 Call-ID 消除歧义。
- SIP 2xx 回报传输阶段。匹配 RP-ACK 或 RP-ERROR 后，网关在同一事务保存终端结果和中心回报。中心通过新的尝试处理内存恢复、重试和请求的状态报告。普通 MT 与状态报告都要求被叫 RP 结果。主发的协议回复可按原 SIP 关联短期重送。
- Workers 指定 HTTP 工作线程总数（至少 2），其中至少一个保留给结果回报；ClaimWorkers 指定并行领取数。每个领取通道持久保存尚未完成的 claimId。SIP 发送通过独立 rtimer 进程执行，site.lua 中 dispatch_batch 限制每次批量，默认值 64。中心超时或失败不会在 SIP 工作进程中等待 HTTPS。SIP 入口仍依赖网关数据库的短事务。
- 中心离线时，新 MO 按稳定提交键分到 64 个配额桶，pending_mo_per_bucket 为每桶上限。达到上限返回 503；已受理提交的重放、注册与 RP 回执继续处理。历史去重键、已完成事件和迟到回执仍需按候选保留策略核算容量。

## 验证

在隔离的 Kamailio 环境准备两个空的测试数据库或专用 schema。GW_DATABASE_URL 与 GW_KAM_DB_URL 指向网关库，后者采用 postgres:// 格式。SMSC_DATABASE_URL 指向独立中心库。提供 SMSC_TEST_BINARY 和 GW_TEST_BINARY 的绝对路径、解包的 IMS_SMS_DIR、psql、OpenSSL 和 Python 3。执行：

```sh
python3 tests/test_kamailio.py
```

测试使用回环端口 7060、7061、9443，以及两个模拟 S-CSCF 的 6060 端口。实际运行两个网关副本、真实 smscd 及 PostgreSQL。覆盖双向 IMS、授权、注册/注销、跨实例 RP 回执、中文分片、内存恢复、到期报告、中心重启和双活并发。测试会强制终止其启动的进程，并向专用测试库写入业务样例，应使用空测试 schema。真实终端、接入侧 IPsec、S-CSCF 触发和语音通话另在完整 IMS 站点验收。

Open5GS 的 nas-sms-cx-profile 可导出语音及短信签约的 Cx XML。使用已启用 sms_over_nas 的隔离 HSS 配置生成 XML 后，运行 `python3 tests/check_ifc.py cx.xml` 核对 INVITE、带短信能力的 REGISTER 和短信 MIME 的 MESSAGE 分别触发配置的 AS。

SMSC 发布的 smsc-contract.pyz 仍可独立运行模拟网关契约，例如 python3 smsc-contract.pyz --sender ip-sm-gw-88。真实 ISC 回归入口为上面的 test_kamailio.py。
