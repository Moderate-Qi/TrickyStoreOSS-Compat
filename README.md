# Tricky Store OSS · 199 兼容增强版

以 TS-OSS 199 为基础，完善日常密钥使用、证书管理和 TEE 环境兼容，重点适配 **! 模式**。配合现有 keybox 和目标应用列表使用，覆盖更新继续沿用原配置。

基于版本：**v3.1.0-199**。增强维护：[Moderate-Qi](https://github.com/Moderate-Qi)。

## 相比原版提升

- **完善 TEE 环境隐藏效果。** 围绕密钥生成、读取、操作和恢复，补齐多种应用调用场景。
- **扩展密钥使用兼容。** 完善生成、导入、签名、解密、应用绑定和授权处理。
- **统一证书与密钥状态。** 改善证书生成、读取、更新，以及同名密钥替换时的结果一致性。
- **完善操作生命周期。** 补齐操作完成、中止、长数据输入、使用次数管理和并行操作场景。
- **加强保存与恢复。** 完善密钥持久化、条目计数、删除及重新读取的配套处理。
- **补丁日期分别管理。** 支持系统、Vendor、Boot 日期配置及按应用设置，与 PIF 日期模式配合使用。

## 使用方式

1. 从本仓库 Releases 下载 `TSOSS-3.1.0-199-compat.14-arm64.zip`。
2. 在 SukiSU Ultra 中刷入，沿用自己的 keybox 和目标列表，然后重启。
3. 使用 TrickyAddon 管理目标应用，新增应用默认选择“生成证书链（!）”。
4. 日期管理可配合本系列 PIF 日期增强版，在 PIF WebUI 中选择并同步。

## 实测记录

| 检测器                        | 本人组合环境的实测结果                        |
| -------------------------- | ---------------------------------- |
| TEE 检测 Demo 1.7            | 77/77 通过，异常 0                      |
| Luna 1.4.4.6               | 8/8，可信环境                           |
| 春秋 Native check-Eros 4.6.2 | Normal                             |
| Trust Attestor 1.5         | 本地与云端 L0–L3 四层通过，44 项通过            |
| LingQingDetector V2.2_fix  | 环境正常，TEE 状态正常                      |
| 密钥认证 1.8.6、2.0.5           | 展示 Google 远程密钥配置与证书链，界面显示引导加载程序已锁定 |

以下截图集中展示这一套组合环境下的密钥与证明结果。

## 实测环境

小米 14 Ultra，HyperOS 3.0.5.0，Android 16，SukiSU Ultra v4.3.0 / 41131-6（LKM），Zygisk Next 1.5.2（864），LSPosed 2.2.1（7912）。系统原始安全补丁日期为 2025-11-01。

## 界面与实测截图

### TEE 检测 Demo 1.7：77/77 通过

<a href="docs/screenshots/tee-demo-17.jpg"><img src="docs/screenshots/tee-demo-17.jpg" alt="TEE 检测 Demo 1.7：77/77 通过" width="360"></a>

### Luna 1.4.4.6：8/8 可信环境

<a href="docs/screenshots/luna-1446.jpg"><img src="docs/screenshots/luna-1446.jpg" alt="Luna 1.4.4.6：8/8 可信环境" width="360"></a>

### Trust Attestor 1.5：本地与云端通过

<a href="docs/screenshots/trustattestor-15.jpg"><img src="docs/screenshots/trustattestor-15.jpg" alt="Trust Attestor 1.5：本地与云端通过" width="360"></a>

### LingQingDetector V2.2_fix：TEE 状态正常

<a href="docs/screenshots/lingqingdetector-22.jpg"><img src="docs/screenshots/lingqingdetector-22.jpg" alt="LingQingDetector V2.2_fix：TEE 状态正常" width="360"></a>

### 密钥认证 1.8.6：远程密钥配置与证书链

<a href="docs/screenshots/key-attestation-186.jpg"><img src="docs/screenshots/key-attestation-186.jpg" alt="密钥认证 1.8.6：远程密钥配置与证书链" width="360"></a>

### 密钥认证 2.0.5：远程密钥配置与证书链

<a href="docs/screenshots/key-attestation-205.jpg"><img src="docs/screenshots/key-attestation-205.jpg" alt="密钥认证 2.0.5：远程密钥配置与证书链" width="360"></a>

### 春秋 4.6.2：Normal

<a href="docs/screenshots/chunqiu-462.jpg"><img src="docs/screenshots/chunqiu-462.jpg" alt="春秋 4.6.2：Normal" width="360"></a>

## 来源、版权与许可证

上游项目：[TS-OSS 199 / dda5277；beakthoven 及原项目贡献者](https://github.com/beakthoven/TrickyStoreOSS)。功能增强、集成和文档由 Moderate-Qi 维护，保留原作者署名与第三方版权记录。

[GPL-3.0-or-later](LICENSE)。具体修改、来源和构建入口见 [CHANGELOG_LOCAL.md](CHANGELOG_LOCAL.md)、[NOTICE.md](NOTICE.md) 和 [BUILDING.md](BUILDING.md)。

## 配套项目

- [PIF 日期管理增强版](https://github.com/Moderate-Qi/PlayIntegrityFix-Dates)
- [HMA-OSS UID 一体化增强版](https://github.com/Moderate-Qi/HMA-OSS-UID)
- [DuckUSB Service 服务增强版](https://github.com/Moderate-Qi/DuckUSB-Service)
- [TrickyAddon 目标管理增强版](https://github.com/Moderate-Qi/TrickyAddon-Targets)

## 免责声明

如有侵权请联系我删除。

仅代表本人使用的当前系统和当前环境下的实测结果，且通过相关检测器不代表所有软件都检测不到环境异常，请勿用于游戏作弊等场景。
