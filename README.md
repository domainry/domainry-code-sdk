# domainry-code-sdk

`domainry-code-sdk` 是具体业务 Agent、Automation 与 Integration 服务接入 Domainry 编码 Runtime 的 Go SDK。

这里的 Agent 指已经确定要调用 Coding Agent 的具体业务 Agent 服务，不是通用的 `domainry-agent` 开发框架。`domainry-agent` 不依赖本 SDK；业务服务之间的消息与调用走各自的 HTTP 业务接口，目标服务、触发条件、消息内容、重试、完成条件和后续动作都由具体业务实现决定。本 SDK 不提供业务路由、委派策略或 Coding Agent 实现。

协议边界只有一条：Goose 委派已经存在的外部 Coding Agent Provider 时使用 ACP；业务服务、Domainry Client、`domainry-code-sdk` 与 Goose Runtime 之间均使用 Domainry HTTP API，事件流使用 SSE。SDK 不暴露也不传输 ACP。

它固定执行以下链路：

1. 使用 Source Owner 自己的 Identity application-service credential 换取精确 grant 的短期 Token。
2. 调用 `domainry-console` 中与来源一一对应的 signed route，取得 Workspace Runtime 连接票据和一次性 Conversation Context。
3. 先直连 Runtime HTTP API；连接失败且 Control 提供 Relay 时，再通过端到端加密 Relay 转发同一套 HTTP 请求与 SSE 事件流。
4. 把调用方持久化的 `message_id`、一次性 Conversation Context 与 HTTP Prompt/Steer 一起提交，随后由 Runtime 统一进入 Guard pending Envelope。

SDK 构造时固定 `agent`、`automation` 或 `integration` 来源。来源不能从单次消息正文或调用参数覆盖；三种来源使用不同 Identity grant，因此调用方不能冒充另一类服务。

SDK 不持有 Guard Token，不调用 Guard，不把 Prompt 交给 Console 或 Control。Prompt 只在 Source Owner 与 Workspace Runtime 之间传输；经 Relay 时使用连接票据派生的 AES-GCM 会话密钥。

目标 HTTP 契约中，`PromptResult` 由 Runtime 的 Run 接收回执和 Event Log/SSE 发布的终态事件提供权威 `RunID`，并投影本次 Run 最后一条有界助手文本，最多 64 KiB；SDK 不会另外收集 Thought、Tool Call、Tool Result、代码事件或 Diff。助手文本本身仍可能包含模型生成的代码片段、链接或错误描述，因此属于非可信模型输出，不得未经业务过滤直接写入日志、Audit 或 Control 元数据，也不能替代 PR、部署和测试的 source-owned 回执。`OutputTruncated` 为真时，Source Owner 必须把结果视为不完整。Steer 只返回已入队的权威 Run/Message 回执，不等待当前 Run 再次完成。

`GetDeliveryEvidence(ExpectedRunID)` 用于取得 Runtime 观察到的结构化交付证据。Runtime 在采集前后都会确认指定 Run 仍是该 Session 的最新终态 Run，并确认 Git 状态在 PR 查询期间没有变化；SDK 还会在调用前后复核 Console 的权威 Session Index。返回值只包含 Run 状态、Git HEAD/分支、工作区是否干净、有限的变更计数以及 GitHub PR 元数据，不返回 Diff、代码、Prompt 或工具输出。当前 Runtime 没有权威测试、部署和发版回执，因此这三个字段固定为 `not_verified`，调用方不得从模型文本推断为已验证。

同步等待连接中断后，SDK 会连同错误返回已经观察到的部分 `PromptResult`；只要 `RunID` 非空，Source Owner 就必须先保存它，再使用 `GetSessionStatus` 跟踪服务端 Session Index。若连接在 Runtime 返回 HTTP 接收回执前就失败，则只能把提交前保存的 Session Index 当作基线，等待出现不同于基线的新 Run ID，不能把旧 Run 当成本次执行。`LoadSession` 要求传入 `ExpectedRunID`，在读取 Event Log 前后都校验该 Run 仍是 Session Index 中的最近 Run 且状态为 `idle`、`closed` 或 `failed`，随后才返回同样有界的最近助手文本投影。双重校验避免并发新 Run 把旧结果冒充本次结果；Source Owner 仍须串行化同一 Session 的投递。恢复文本与模型输出都不能替代 PR、部署和测试的 source-owned 回执。

Source Owner 必须持久化 Workspace、Session、稳定 `message_id` 和消息内容指纹。网络失败、Guard 不可用或人工复核后，只能用相同 `message_id` 和相同内容重试；SDK不会生成一个新 ID 绕开已有 pending Envelope。

可使用 `codesdk.ContentFingerprint(content)` 生成与 Domainry Client 相同语义的 SHA-256 内容指纹。SDK 默认拒绝 HTTP 重定向，避免 Identity 或 Runtime 短期凭据被转发到另一个 Origin。

Console 拒绝响应可通过 `errors.As` 解出 `*codesdk.HTTPError`，读取稳定 `Code` 与 `Retryable`；Runtime 拒绝响应可解出 `*codesdk.RuntimeHTTPError`，读取 `Status` 并调用 `Retryable()`。连接错误只暴露直连/Relay 路由和 HTTP 状态，不回显可能包含短期 Token 或 Relay Ticket 的 URL。

```go
client, err := codesdk.New(codesdk.Config{
    ConsoleEndpoint: consoleEndpoint,
    Identity: identityFactory,
    Application: identitysdk.ApplicationRef{
        TenantID: tenantID,
        ApplicationKey: applicationKey,
    },
    Source: codesdk.SourceAgent,
})
if err != nil {
    return err
}

session, err := client.NewSession(ctx, codesdk.NewSessionRequest{WorkspaceID: workspaceID})
if err != nil {
    return err
}

content := []codesdk.ContentBlock{codesdk.Text("Fix the reported bug and prepare a PR")}
fingerprint, err := codesdk.ContentFingerprint(content)
if err != nil {
    return err
}
// 持久化 persistedMessageID 与 fingerprint 后再提交。
result, err := client.Prompt(ctx, codesdk.PromptRequest{
    WorkspaceID: workspaceID,
    SessionID: session.SessionID,
    MessageID: persistedMessageID,
    Content: content,
})
if err != nil {
    if result.RunID != "" {
        // 先持久化 result.RunID，再通过 Session Index 恢复。
    }
    return err
}
if result.OutputTruncated {
    return errors.New("coding result is incomplete")
}

evidence, err := client.GetDeliveryEvidence(ctx, codesdk.DeliveryEvidenceRequest{
    WorkspaceID: workspaceID,
    SessionID: session.SessionID,
    ExpectedRunID: result.RunID,
})
if err != nil {
    return err
}
if evidence.RunStatus != codesdk.DeliveryRunCompleted ||
    !evidence.Repository.Clean ||
    evidence.PullRequest.VerificationStatus != codesdk.EvidenceVerified {
    return errors.New("coding delivery is not ready for a completed Agent Delivery")
}
```

`Prompt` 先取得 HTTP Run 接收回执，再通过 SSE 等待该 Run 终态；`Steer` 只等待 HTTP 入队回执。如果调用上下文提前取消，SSE 会关闭，但已经由 Runtime 原子接管的 Run 不会因为客户端断线而停止；Source Owner 应通过 Session Event/Run 状态继续跟踪结果，终态后再用 `LoadSession` 恢复最近的助手文本。
