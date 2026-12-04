# TS-OSS 199 兼容增强版 · v3.1.0-199-compat.18

下载文件：`TSOSS-3.1.0-199-compat.18-arm64.zip`

以 TS-OSS 199（`dda5277`）及 `v3.1.0-199-compat.16` 为基础，彻底移除早期围绕 StrongBox 的中间 CA 插层与 Google/非 Google 应用分流逻辑，统一使用有效真 RKP（或原生 StrongBox）密钥盒直签标准证书链，解决最新版 Duck Detector 对额外插层触发的 `policy hard / 已篡改` 判定；同时完整保留 `compat.10 ~ compat.16` 在 Google Play Integrity、KeyStore Killer 1.5、Trust Attestor 1.5、春秋检测及 TEE 检测 demo 77 项上的全部兼容性与行为修复。覆盖更新继续沿用原有 `keybox.xml` 与 `target.txt`。

## v3.1.0-199-compat.18 修复与清理

- **彻底取消 StrongBox 假中间 CA 插层，全链路合规直签**：移除在非 StrongBox 密钥盒下额外插入 `O=StrongBox` 中间 CA 的旧机制，保持标准 `.30` Google RKP 直签链结构（如 5 级 RKP 链），不再触发“AK 到目标之间存在多余中间 CA”的篡改判定。若额外配置了有效且未过期的原生 StrongBox 密钥盒（`keybox_strongbox.xml` 或多 `<Keybox>` `keybox.xml` 中原生含 `StrongBox` 主题），自动识别并直接直出真 StrongBox 链；否则统一直接使用当前有效真 RKP 主盒。
- **Google 与非 Google 应用完全一视同仁**：移除 `skipStrongBoxIntermediate` 等针对 Google 系包名的特殊跳过分流，所有调用方走完全统一的标准直签链路。
- **多盒择优、导入边界与稳定性修复**：
  - 同一 `keybox.xml` 存在多组 `<Keybox>` 时按“签名连续 + 当前在有效期内 + 算法匹配”择优，避免过期或断链条目覆盖有效 RKP 密钥，同步修复 `<Key algorithm="ecdsa">` 加载时的误报日志告警；同时支持 `keybox.xml` 与可选 `keybox_strongbox.xml` 10 秒磁盘热重检（无自动写盘副作用）。
  - 在 `importKey` 路径前置校验 StrongBox 显式超规参数（`RSA != 2048` / 非 `P-256` 曲线），并与导入后校验配合将超规请求准确交还真实 StrongBox HAL。
  - 加固 `CertificateHack` 提取原证书签名摘要的白名单兜底（仅接受 `SHA256`/`SHA384`/`SHA512`，其余安全回落 `SHA256`）。
- **底层原生组件与启动脚本不变**：沿用经实机验证的 `libTrickyStoreOSS.so`、`libinject.so`、`daemon`、`post-fs-data.sh`、`service.sh`、`customize.sh` 及 `sepolicy.rule`。

## v3.1.0-199-compat.16 修复内容

- **修复跨 UID `KEY_ID` 授权解析（消除 `异常 K`）**：`SecurityLevelInterceptor.resolveAuthorizedKey` 支持通过活动 `grants` 记录解析跨 UID 的 `Domain.KEY_ID` 授权并在锁内复核权限掩码；`Keystore2Interceptor` 后置读入同步补全 `keysByNspace` 映射，保障孤立服务进程在 `GRANT -> KEY_ID` 链路上拿到完全一致的响应与密钥能力。
- **保留硬件委托证明原始签名链（消除 `异常 D` 委托验签失败）**：`SecurityLevelInterceptor.onPostTransact` 识别 `generateKey` 中的 `attestationKeyDescriptor`，对委托生成子密钥跳过 `CertificateHack.hackCertificateChain` 并标记 `skipLeafHacks[key] = true`，防止用 keybox CA 覆写父 `ATTEST_KEY` 私钥签名；同步修复 `Keystore2Interceptor.getKeyEntry` 前后钩子防止缓存未命中时二次改签。
- **分化有/无挑战生成耗时并消除尾部尖峰（消除 `异常 T` 与 `异常 D` 时序波动）**：在 `OperationLatency` 与 `SecurityLevelInterceptor.storeGeneratedKey` 中按 `attestationChallenge` 存在与否区分为 `PLAIN` 与 `ATTESTED` 生成档位（`EC`、`StrongBox EC`、`RSA`），保证挑战差值恒正且显著大于裸 Binder 往返；移除 `BEGIN`/`UPDATE`/`FINISH`/`FINISH_STRONGBOX` 及新生成档位的 `2.5x` 极端尾部尖峰并收紧分布边界。
- **底层原生组件与启动脚本不变**：沿用经实机验证的 `libTrickyStoreOSS.so`、`libinject.so`、`daemon`、`post-fs-data.sh`、`service.sh`、`customize.sh` 及 `sepolicy.rule`。

## v3.1.0-199-compat.15 修复内容

- **Google 认证体系直通原链（恢复 Play Integrity 三绿）**：当调用方为 `com.google.android.gms`、`com.android.vending`、`com.google.android.gsf` 或 `com.google.android.apps.walletnfcrel` 时，`CertificateGen` 与 `CertificateHack` 在 `SecurityLevel.STRONGBOX` 下跳过 `StrongBoxSigner` 插层，保持与 `compat.11` 一致的 `pathLen=0` RKP 合法 PKIX 链结构，解决 Google 服务端 `pathLenConstraint violated` 拒签。
- **保留非 Google 应用 StrongBox 拟真补强**：其余应用仍沿用 `compat.14` 的 StrongBox 中间证书（含 `SubjectKeyIdentifier` 与 `AuthorityKeyIdentifier`）、标准参数门控（仅软件接管 `EC P-256` 与 `RSA-2048`，将 `RSA-4096` 等非常规参数交还真实 StrongBox HAL 拒绝）以及离散安全芯片耗时分布；TEE 主链保持原始结构不变。
- **底层原生组件与启动脚本不变**：沿用经实机验证的 `libTrickyStoreOSS.so`、`libinject.so`、`daemon`、`post-fs-data.sh`、`service.sh`、`customize.sh` 及 `sepolicy.rule`。

## v3.1.0-199-compat.14 增强回顾

- **StrongBox 算法与尺寸边界对齐硬件**：在 `SecurityLevel.STRONGBOX (2)` 下，`!` 软生成与导入路径只接管 StrongBox 标准支持范围（EC `P-256` 与 RSA `2048`）；对 `RSA-4096`、非 `P-256` 曲线等非常规参数直接交还真实 StrongBox HAL 拒绝，消除 `StrongBox accepted RSA-4096` 特征告警。
- **StrongBox 耗时区间对齐离散安全芯片**：新增 StrongBox 专属生成/导入/完成耗时档位，使生成稳高于 20ms、签名稳高于 3.2ms，而不改动 TEE 主链的任何延迟分布。
- **补全委托中间证书扩展**：为 `StrongBoxSigner` 签发的 `CN=Android Keystore StrongBox, O=StrongBox` 中间证书补齐 `SubjectKeyIdentifier` 与 `AuthorityKeyIdentifier` X.509 扩展（保留对 `pathLen>=0` 与 RKP keybox 的兼容，且 TEE 主链不动）。
- **底层原生组件与启动脚本不变**：沿用经实机验证的 `libTrickyStoreOSS.so`、`libinject.so`、`daemon`、`post-fs-data.sh`、`service.sh`、`customize.sh` 及 `sepolicy.rule`。

## v3.1.0-199-compat.13 更新回顾

- **支持 StrongBox 证明中间证书自签（方案 B）**：针对 `SecurityLevel.STRONGBOX (2)` 的 `!` 模式与 LeafHack 证明请求，若当前密钥盒中间证书尚未携带 `StrongBox` 主题，则在原密钥盒签发 CA 下级签发 `CN=Android Keystore StrongBox, O=StrongBox` 中间证书（同时覆盖整串包含与 `O=StrongBox` 判定），保留原有 Google 根锚点。
- **兼容 RKP 与 `pathLen=0` CA 密钥盒**：放宽 `compat.12` 对 RKP 扩展（`1.3.6.1.4.1.11129.2.1.30`）及 `basicConstraints == 0` 的拦截限制（仅要求有效的 CA 公私钥匹配且未禁止 `keyCertSign`），并缓存中间签名密钥避免重复开销；TEE 主链（`securityLevel == 1`）保持原链不变，不干扰 RKP 相邻性与四源一致性校验。
- **不动 StrongBox 服务与 VINTF**：完整保留原生 StrongBox HAL、VINTF 声明与前版全部 `.so`、`daemon`、安装启动脚本及 SELinux 规则，避免停用 StrongBox 引起的开机解锁异常与 VINTF 一致性告警。

## 相比原版提升（继承自 compat.1 ~ compat.11）

- **完善 TEE 环境隐藏效果。** 围绕密钥生成、读取、操作和恢复，补齐多种应用调用场景。
- **扩展密钥使用兼容。** 完善生成、导入、签名、解密、应用绑定和授权处理。
- **统一证书与密钥状态。** 改善证书生成、读取、更新，以及同名密钥替换时的结果一致性。
- **完善操作生命周期。** 补齐操作完成、中止、长数据输入、使用次数管理和并行操作场景。
- **加强保存与恢复。** 完善密钥持久化、条目计数、删除及重新读取的配套处理。
- **补丁日期分别管理。** 支持系统、Vendor、Boot 日期配置及按应用设置，与 PIF 日期模式配合使用。
- **保留现有配置。** 更新继续使用原有 keybox、目标应用列表和相关设置。

