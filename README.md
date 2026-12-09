# 通风控制器台架取证

设施运维员可以用本项目复核社区养老站和托育点的合成通风控制试次。台架从项目内的样本源码构建一个 Linux ELF 控制器和两个策略库。两种库在整个试次都已加载。试次记录包括实际选中的策略、风机占空比、来源制品及阶段，供验收和复查。站点、工况和阈值仅适用于台架。

## 运行环境

使用 Linux x86-64、Node.js 22.23.4、npm 10.9.9、GCC 12.2.0、GNU Binutils 2.40。项目使用 Node.js 内置模块。测试、构建、运行均可离线执行。当前用户需要能通过 Linux procfs 读取自己创建的直接子进程的映射和内存。工作目录和归档目录使用支持硬链接的本机文件系统。

```sh
npm run build
npm test
npm run acceptance
```

构建同时核对本项目解析的 ELF 标识和符号能与 GNU readelf 对应。每次采集在隔离的临时目录构建和运行项目内的样本，完成后清理。

## 操作

```sh
node src/cli.js inventory
node src/cli.js run --store work --id morning --site nursery --condition normal
node src/cli.js show --store work --id morning
node src/cli.js attest --store work --id morning
node src/cli.js list --store work
node src/cli.js coverage --store work --anchor morning
```

`run` 接收 `nursery` 与 `residence` 两种站点，工况为稳定进风 `normal`、入口冷风 `draft`、风道阻滞 `blocked`。启动阶段和工况稳定后的阶段各记录一次。采集会核对控制器进程身份、执行地址所在映射和函数入口字节。读数中的温度为 0.1 ℃，占空比为百分数。相同 ID 的归档只能提交一次。采集失败通过标准错误返回，试次可以更换 ID 或在无已归档记录时重试。

试次结论有 `accepted`（通过）、`expected-reserve`（该阻滞工况允许设备使用内置保底策略）和 `review`（待人工复查）。`show` 会核对归档摘要及证据内部一致性。摘要用于检测损坏。`attest` 使用当前台架制品复核历史记录中的映像、符号地址和字节。两种复核的输出各自保留明确的失败原因。

`compare --store DIR --baseline ID --candidate ID` 对同站点、同工况、同制品、同规则两次试次比较可观察差异。动态装载绝对地址用于查证，比较采用映像相对地址和制品身份。`list` 支持 `--after` 游标及 `--limit`。坏记录在列表中可见。`coverage` 基于参照试次的制品和规则版本归集两个站点的验收覆盖。待复查记录继续可见，即使同组另有通过记录。发现无法读取的记录或达到 `--cap` 扫描上限而还有未扫描数据时，覆盖结论为 `undetermined`。

程序的成功结果以 JSON 输出到标准输出，错误输出到标准错误。退出状态 64 表示参数错误，66 表示记录不存在，73 表示编号已占用，1 表示其他运行错误。通过和待复查均是成功完成并归档的业务结果。

## 双接口兼容台架

部分通风控制器以两个公开入口名发布同一段机器码：旧接口兼容名与新版正式接入名解析到同一函数地址、同一入口字节，风机输出也可能完全相同。地址、映射和入口字节只能证明“执行了该共享入口”，无法在两个接口之间裁决。本项目为这类台架额外构建一组自建良性 ELF，并提供两条相互独立、可分别开关的证据通道：

- 入口证据（`entry`）：经 procfs 读取检查点帧、函数指针、所在可执行映射和入口字节，证明执行的是共享机器码入口。
- 调用名证据（`call`）：通过无需 root 的 glibc `ld.so` 审计模块（`LD_AUDIT`）记录按程序顺序排列的 `BIND`/`CALL` 事件，`CALL` 为每次经过 PLT 的真实调用并带公开符号名。

双接口制品为 `libduo.so`（同地址双名）、`dual`（PIE 控制器）与 `dual_audit.so`（审计模块，仅取证用，不计入受验映像）。控制器支持三种运行方式：`legacy`（始终旧接口）、`modern`（始终新版接口）、`switch`（开机走旧接口，稳定后切换新版接口）。

```sh
npm run alias-acceptance
node src/cli.js alias-inventory
node src/cli.js alias-run --store work --id m1 --mode modern --evidence both
node src/cli.js alias-run --store work --id e1 --mode modern --evidence entry
node src/cli.js alias-run --store work --id c1 --mode modern --evidence call
node src/cli.js alias-run --store work --id s1 --mode switch --evidence both
node src/cli.js alias-show --store work --id s1
node src/cli.js alias-attest --store work --id s1
node src/cli.js alias-list --store work
```

每个检查点独立裁决，结论为 `modern-interface`、`legacy-interface`、`interface-indeterminate`、`evidence-conflict` 或 `unsupported-name`。裁决原则：

- 仅入口证据时，两个接口名共享同一地址与字节，接口归属保留为 `interface-indeterminate`，并明确给出原因；该试次结论为 `review-indeterminate`，`modernAcceptance` 恒为 `false`，不会被计作新版接入通过。
- 存在调用名证据时，按该阶段切片内的真实 `CALL` 名裁决。`switch` 试验中阶段 1 锁定为旧接口、阶段 2 才是新版接口；按严格前缀切片，较晚的观察不会改写较早调用的归属，因此切换试验整体不构成新版接入验收。
- 只有每个检查点都有调用名证据且均指向新版入口，`modernAcceptance` 才为 `true`（结论 `modern-accepted`）。
- 缺少任一侧证据时仍可复核其余结论：仅调用名（`call`）能裁决接口但无入口字节佐证；仅入口（`entry`）能证明执行了共享入口但接口不确定。案卷会记录实际具备的通道。

双接口案卷使用独立后缀 `.alias.json`，与单入口案卷（`.json`）可存于同一目录而互不干扰，各自的 `list`/`show`/`attest` 只检索本类记录。案卷同样经规范 JSON 加 SHA-256 密封，篡改裁决或调用名会在重新计算时被拒绝；`alias-attest` 用当前台架制品独立复核映像身份、共享入口事实、逐阶段入口字节和审计模块身份。原有的单入口台架、命令与案卷保持不变，仍可照常查看与核验。

