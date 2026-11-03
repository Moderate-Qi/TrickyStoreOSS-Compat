# 构建与发行

基准提交与增强版本见 `publication/UPSTREAM.json`。以下命令在仓库根目录运行；Windows 使用 `gradlew.bat`，Linux/macOS 使用 `./gradlew`。

获取子模块：

```sh
git submodule update --init --recursive
```

## TS-OSS 199 compat.10

环境：JDK 21，Android SDK 37，NDK 29.0.14206865，CMake 3.28 或更新版本。PLTI 源码和 AOSP 头文件保持上游基准。

完整源码构建入口：

```sh
./gradlew :app:assembleRelease
```

Gradle 生成 DEX、原生组件并组装模块，产物位于 out。ARM64 发行可在 Android 构建参数中选择 arm64-v8a。

compat.10 使用 TSOSS199 原生 CI 组件，功能增强位于 DEX 与 post-fs-data.sh。ARM64 安装脚本模板位于 publication/module-template，打包入口选择原生 CI 中的 arm64-v8a 文件并加入来源与修改记录。保留原版 `TSOSS199-upstream.zip` 作为 native 输入，把重建 APK 交给：

```sh
python publication/package_compat.py --base release-input/TSOSS199-upstream.zip --apk app/build/outputs/apk/release/app-release-unsigned.apk --output publication-output/TSOSS-3.1.0-199-compat.10-arm64.zip
```

APK 文件名以 Gradle 输出为准。发行包采用 TSOSS199 ARM64 native 与 compat.10 DEX。`verification` 保存生产逻辑验证入口和 TrustAttestor MIT 参考代码，测试脚本中的主机路径按使用环境配置。
