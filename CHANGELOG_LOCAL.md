# 增强更新记录

## v3.1.0-199-compat.18

基于 `v3.1.0-199-compat.16`（上游底包维持 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`），清理早期围绕 StrongBox 的中间 CA 插层与包名分流，并增强多 Keybox 有效性筛选与密钥盒热重载可靠性：

- **移除 StrongBox 中间 CA 插层，全链路直签真实 RKP / 原生 StrongBox 密钥盒**：彻底移除 `StrongBoxSigner` 中往普通 TEE 密钥盒下方伪造插入 `O=StrongBox` 中间 CA 的逻辑，消除新版 Duck Detector 对 `.30` RKP 链插入额外中间 CA 触发的 `policy hard / 已篡改` 判定。保留原生真 StrongBox 密钥盒（`keybox_strongbox.xml` 或多条目 `keybox.xml` 中自带有效 `StrongBox` 主题且证书链连续未过期）的优先识别与直签能力；未配置原生 StrongBox 密钥盒时统一直接回落有效主 RKP 密钥盒直签标准链。
- **取消 Google 与非 Google 应用区别对待**：移除 `PkgConfig.pkixStrictGooglePackages` 与 `skipStrongBoxIntermediate` 分流逻辑，Google 生态应用（GMS / Play Store / Wallet）与所有第三方应用执行完全一致的直签链规范。
- **增强 Keybox 解析筛选与代码缺陷修复**：支持解析同一 XML 内多组 `<Keybox>` 并按证书链签名连续性、当前有效期与算法匹配度自动择优，防止过期或断链盒覆盖有效真 RKP 盒，并修复 `ecdsa` 算法属性与 `EC` 规范化名比对引起的误报日志告警；补充 `/data/adb/tricky_store/keybox_strongbox.xml` 监听与 10 秒磁盘状态兜底巡检（不自动生成或写入冗余备份文件）；提前拦截 `importKey` 下 StrongBox 显式超规参数，并加固 `CertificateHack` 摘要名称提取兜底。
- **完整保留既有核心兼容性与行为修复**：完整继承 `compat.10 ~ compat.16` 在 `!` 模式生成/导入、`UsageTracker` 限次精确扣减、跨 UID `KEY_ID` 授权（`异常 K`）、硬件委托 `ATTEST_KEY` 保护（`异常 D`）、StrongBox 能力边界与分挑战延迟分布（`异常 T`/`D`）上的全部验证成果；底层原生组件与启动脚本零改动。

增强维护：Moderate-Qi，2026-12-04。

## v3.1.0-199-compat.16

基于 `v3.1.0-199-compat.15`（上游底包维持 `dda5277d10b948ba6bec362252ec41f8bbbd9f97`），针对 `KeyStore Killer 1.5` 触发的跨应用读取（`异常 K`）、委托签名破坏（`异常 D`）及生成/操作时序偏差（`异常 T`/`D`）实施 Kotlin 拦截层最小修复，同时完整保留 `compat.15` 对 Duck Detector、春秋检测、TEE 检测 demo 77 项、Trust Attestor 1.5 与 Google Play Integrity 三绿的既有效果。

- **修复跨 UID `KEY_ID` 授权解析（`异常 K`）**：`SecurityLevelInterceptor.resolveAuthorizedKey` 在 `Domain.KEY_ID` 分支下新增对跨 UID `grants` 记录的匹配及锁内二次核验（`grantedAccessVector`），并保留 `DescriptorProvenance.GRANT` 身份以便 `Keystore2Interceptor.getKeyEntry` 直接命中授权者响应；同时在 `Keystore2Interceptor.onPostTransact` 中补充将 `metadata.key.nspace` 写入 `keysByNspace`，避免孤立服务进程经 `GRANT -> KEY_ID` 访问同一密钥时被误拒或漏转真系统而触发 `-7` / 数据分叉。
- **保护硬件委托证明链免受叶证书改写（`异常 D`）**：`SecurityLevelInterceptor.onPostTransact` 在解析 `generateKey` 请求时一并读取 `attestationKeyDescriptor`；当存在指定父 `ATTEST_KEY` 时跳过 `CertificateHack.hackCertificateChain`，保持真 HAL/父私钥签发的原始委托证书与链结构不变，仅补齐 `authorizations` 并写入 `skipLeafHacks[key] = true`；同步修正 `Keystore2Interceptor` 的 `getKeyEntry` 前置 `shouldSkipLeafHackFor` 缓存回退与后置拦截门控，确保缓存失效后也不再二次重签破坏 `D1` 验签。
- **按挑战存在与否分化生成耗时并消除尾部尖峰（`异常 T`/`D`）**：在 `OperationLatency` 中保留原有 `random` 字段、校准钩子及既有 `Kind` 最低阈值，新增按是否有 `attestationChallenge` 区分的 `KEY_GEN_EC_PLAIN`/`KEY_GEN_EC_ATTESTED`/`KEY_GEN_EC_STRONGBOX_PLAIN`/`KEY_GEN_RSA_PLAIN`/`KEY_GEN_RSA_ATTESTED` 等档位，在 `SecurityLevelInterceptor.storeGeneratedKey` 按挑战分支调度，确保 `dAtt = ecAtt - ecPlain` 恒正且 `ecPlain` 明显高于裸 Binder 往返耗时；同时移除 `BEGIN`/`UPDATE`/`FINISH`/`FINISH_STRONGBOX` 与新生成档位的 `4%` 2.5 倍极端尾部跳跃并收窄对数正态抖动范围，避免随机波动触发时序异常。
- **原生与系统组件零改动**：不新增 Zygisk/进程内挂钩，不修改 `binder_interceptor.cpp`、`.so`、`daemon`、StrongBox 服务或 VINTF，继续沿用既有的开机自启与安装脚本。

增强维护：Moderate-Qi，2026-12-02。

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
