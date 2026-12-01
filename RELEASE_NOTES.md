# TS-OSS 199 兼容增强版 · v3.1.0-199-compat.13

下载文件：`TSOSS-3.1.0-199-compat.13-arm64.zip`

以 TS-OSS 199（`dda5277`）及 `v3.1.0-199-compat.11` / `compat.12` 为基础，在完整保留此前全部 `!` 模式兼容、限次密钥与隐藏行为的前提下，新增对 StrongBox 证明中间证书主题的兼容支持，解决 Duck Detector 2026.12.01 新增的 StrongBox 检测异常。配合现有 keybox 和目标应用列表使用，覆盖更新继续沿用原配置。

## v3.1.0-199-compat.13 本轮更新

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

# 
