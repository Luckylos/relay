# ADR 0001: Single Authoritative Identity Projection

> **状态：已被当前范围取代（2026-11-17）。** 本 ADR 记录此前整请求投影决策，保留为历史。当前采用 [Codex 身份投影](../../codex-ingress/README.md)与 [Claude 身份及 attribution 联动](../../claude-ingress/README.md)，保留原动态字段与身份算法，不再采用此处的 credential/target 身份隔离及整请求权威投影。

用户明确确认 Q10：采用无状态、按 credential + target 隔离的单次权威投影，每个请求由一个 ingress 生成权威客户端身份；同一原始会话提示的正常重试维持关联，不保证多个 ingress 串联再投影后动态身份不变，也不信任调用方声称已投影而跳过处理。
此边界取代旧 two-hop 动态身份不变契约，选择不为串联幂等增加存储或认证承载协议，也不把所有 session 固定为一个值。
