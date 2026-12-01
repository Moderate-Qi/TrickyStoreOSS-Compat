# 增强更新记录

## v3.1.0-199-compat.15

基于 `v3.1.0-199-compat.14`（上游底包维持 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`），修复 `pathLen=0` 的 RKP 密钥盒在 `compat.13/14` 下无法通过 Google Play Integrity 三绿的问题。

- 在 `PkgConfig`、`CertificateGen` 与 `CertificateHack` 中新增 Google 认证生态调用方识别（`com.google.android.gms`、`com.android.vending`、`com.google.android.gsf`、`com.google.android.apps.walletnfcrel`）：上述系统包申请 `SecurityLevel.STRONGBOX` 证明时跳过 `StrongBoxSigner` 中间证书插层，直接保留 `pathLen=0` RKP 原始链结构以通过 Google 后端 RFC 5280 PKIX 路径长度校验（与 `compat.11` 行为一致）。
- 其余非 Google 应用保持 `compat.14` 的 StrongBox 中间证书签发、参数边界门控（仅接管 `EC P-256` / `RSA-2048`）、`SKI`/`AKI` 扩展与离散安全芯片延迟分布，TEE 主链全程不动。

增强维护：Moderate-Qi，2026-12-02。

## v3.1.0-199-compat.14

基于 `v3.1.0-199-compat.13`（上游底包维持 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`）继续强化 StrongBox 拟真行为与证书标准细节。

- StrongBox（`SecurityLevel.STRONGBOX`）模式下，仅在 `!` 软生成/导入路径承接标准能力范围（EC `P-256` 与 RSA `2048`），将 `RSA-4096` 与非 `P-256` 曲线等超出硬件能力的请求转发给真实 StrongBox HAL 处理，避免在 `!` 模式下错误接受 `RSA-4096` 暴露软实现特征。
- 为 `StrongBoxSigner` 委托签发的 StrongBox 中间证书补全标准非关键 `SubjectKeyIdentifier` 与 `AuthorityKeyIdentifier` 扩展，并修正相关注释术语。
- 为 `OperationLatency` 新增 StrongBox 专用延迟档位（`KEY_GEN_EC_STRONGBOX` 最低 24ms / 中位 45ms、`IMPORT_STRONGBOX` 最低 22ms / 中位 35ms、`FINISH_STRONGBOX` 最低 3.2ms / 中位 7.0ms），使耗时落在离散 SE 预期区间，同时保持 TEE 路径分布完全不变。

增强维护：Moderate-Qi，2026-12-01。

## v3.1.0-199-compat.13

基于 `v3.1.0-199-compat.11` 与本地 StrongBox 自签候选（`compat.12`），底包保持上游 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`。

- 新增 `StrongBoxSigner`，仅当证明请求运行在 `SecurityLevel.STRONGBOX (2)` 且原密钥盒中间证书未含 `StrongBox` 主题时，由密钥盒签发CA向下生成含 StrongBox 标记（`CN=Android Keystore StrongBox, O=StrongBox`）的中间证书并插入叶证书与密钥盒链之间；保留原有 Google 根锚点与 TEE 主链（`SecurityLevel.TRUSTED_ENVIRONMENT`）结构不动。
- 按方案 B 放宽签发准入：支持 `basicConstraints >= 0`（含 `pathLen=0`）与携带 RKP 扩展（`1.3.6.1.4.1.11129.2.1.30`）的 CA 密钥盒，并按父证书与公钥哈希缓存派生的 StrongBox 中间签名器，避免重复生成密钥对。
- 同时覆盖 `!` 生成模式（`CertificateGen.certificateChainForKey` / `generateChain`）与 LeafHack 模式（`CertificateHack.hackLeaf`），不停止 StrongBox HAL 服务、不改写 VINTF XML，确保开机解锁与现有检测兼容不受破坏。

增强维护：Moderate-Qi，2026-12-01。

## v3.1.0-199-compat.11

基于 `v3.1.0-199-compat.10`（上游底包 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`）。

- 修复限次密钥在额度耗尽清理或同别名替换后，已提前打开的操作完成时未校验原密钥实例配额的问题。
- 为每个密钥实例增加独立的 `UsageTracker` 共享状态，并在同一锁内串行执行额度检查、运算与持久化扣减，确保后续已打开操作在耗尽时返回 `KM_ERROR_KEY_MAX_OPS_EXCEEDED (-56)`，且不消耗或误删替换后的新密钥。
- 重启恢复持久化密钥时清理已耗尽记录（剩余 `<= 0` 不再恢复为可用密钥），同时保持原有 `!` 模式、证明回复时差、操作生命周期与兼容性改动不变。

增强维护：Moderate-Qi，2026-11-15。

## v3.1.0-199-compat.10

基于上游 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`。

- 完善 ! 模式下的密钥生成、导入、证书更新和使用场景。
- 补齐操作生命周期、次数限制、保存恢复和条目计数。
- 加入独立日期路由，并完善证明回复与读取的一致性。

增强维护：Moderate-Qi，2026-11-03。
