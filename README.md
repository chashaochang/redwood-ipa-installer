# RedwoodIPAInstaller（「IPA 安装器」）

面向 **红魔 10 Pro (`NX789J` / SM8750) 原生 iOS 26.6.2 (`23G90`)** 的独立原生 IPA 安装器 App。

无需额外安装 `unzip` 或第三方签名工具，在手机端即可获得类似安卓安装包的交互体验：在 Safari 下载或在「文件」App 直接点击 `.ipa` 即可弹出安装确认页，或在 App 内直接选择 `.ipa` 安装，并支持已安装 IPA 应用列表管理、重签与卸载。

---

## 核心特性

1. **点击 `.ipa` 直接安装（安卓安装包体验）**：
   - `Info.plist` 注册 `com.apple.itunes.ipa`（`.ipa`）为 `Owner`。
   - 在 Safari 下载完成或「文件」App 中点击 `.ipa` 即可唤起 `RWInstallSheetViewController`：显示应用图标、名称、版本、Bundle ID、安装包/解压大小、`/private/var` 剩余空间、架构（`arm64` / `arm64e`）与砸壳状态（`cryptid`）。
   - 安装中实时展示进度条；安装完成直接点 **「打开应用」**。
2. **原生文件选择 + 已装应用管理**：
   - 主界面顶部显示 `/private/var`（5.5 GiB 可写 HFSX 卷）可用空间进度条。
   - **「选择 IPA 文件安装」**调用原生 `UIDocumentPickerViewController`。
   - 下方列表展示 `/var/jb/Applications` 已装应用，点击直接打开，左滑支持 **重签** / **卸载**（硬保护 `Sileo.app` 与自身不被覆盖或误删）。
3. **内置零外部依赖流式核心（`rw_ipa_core.h` + `rw-ipainst-helper`）**：
   - 内置纯 C ZIP / ZIP64 解析与流式解压（仅依赖系统 `zlib`，无需安装 `unzip`）。
   - 严格路径穿越、符号链接逃逸与 Zip Bomb 防护，全程 `lstat()` 不跟随符号链接。
   - 调用 `/var/jb/usr/bin/ldid` 保留原有 entitlements 自签并写入 `/var/jb/Applications/<App>.app`，经 `/var/jb/usr/bin/uicache -p` 注册桌面图标。
   - 检测到未砸壳包（`cryptid=1`）时默认拦截并提示，亦提供开关调用本机 `/redwood/bin/redwood_fpdec` 尝试凭据解密。
   - 零 `PrivateFrameworks` 静态链接、零空载轮询定时器、零 `system()`/`sh -c` Shell 拼接。

---

## 目录结构

```text
redwood-ipa-installer/
├── src/
│   ├── rw_ipa_core.h              # 纯 C ZIP/ZIP64 解析、流式解压、Mach-O/cryptid 检测与 XML/bplist00 解析
│   ├── rw_ipainst_helper.c        # 04755 setuid-root 安装助手 (inspect/install/uninstall/resign/list)
│   ├── RedwoodIPAInstallerApp.m   # 原生 iOS 26 UIKit App
│   ├── Info.plist                 # 声明 .ipa 文档类型与场景配置
│   ├── entitlements_app.plist     # 主程序权限声明
│   └── entitlements_helper.plist  # 助手权限声明
├── resources/
│   └── gen_app_icon.py            # 纯 Python stdlib 生成 120x120 / 180x180 图标
├── scripts/
│   ├── make_deb.py                # 生成 rootless .deb 与 /var/jb 相对路径 .tar.gz
│   ├── build_macos.sh             # macOS Xcode 一键编译、签名、otool -L 审计与打包
│   └── deploy_device.sh           # 通过 hot.py USB 通道或 SSH 一键部署到真机
├── tests/
│   └── test_ipa_installer_host.py # 宿主机 C 核心单测 + 助手端到端沙箱测试 + 静态审计
├── HANDOFF.md                     # 给 Mac 端 AI 的协作编译、部署与真机实测交接手册
└── README.md
```

---

## 与 `gitea.xiaobaihome.cn` 同步（仅限 HTTPS）

> **注意**：`gitea.xiaobaihome.cn` **不支持 SSH**，请全程使用 **HTTPS** 协议同步：

```bash
# 绑定远程仓库（替换 <你的用户名>）
git remote add origin https://gitea.xiaobaihome.cn/<你的用户名>/redwood-ipa-installer.git

# 推送主分支（使用 Gitea 账号密码或 Personal Access Token）
git push -u origin main
```

在家里的 Mac 上拉取：

```bash
git clone https://gitea.xiaobaihome.cn/<你的用户名>/redwood-ipa-installer.git
cd redwood-ipa-installer
```

---

## Mac 编译、单测与部署

1. **运行宿主机回归测试**（macOS / Linux 均可）：
   ```bash
   python3 tests/test_ipa_installer_host.py
   ```
2. **在 Mac 上编译与打包**（需已安装 Xcode）：
   ```bash
   ./scripts/build_macos.sh
   ```
   产物输出在 `dist/`：
   - `dist/redwood-ipa-installer.tar.gz`
   - `dist/com.redwood.ipainstaller_1.0.0_iphoneos-arm64.deb`
   - `dist/SHA256SUMS.txt`
3. **部署到红魔 10 Pro (`NX789J`) 真机**：
   - 通过 USB Dual-CDC `hotd`：
     ```bash
     ./scripts/deploy_device.sh --hot-py /path/to/nx789j-hakios-ios26/scripts/host/hot.py
     ```
   - 或通过 OpenSSH（含 `hot.py tunnel`）：
     ```bash
     ./scripts/deploy_device.sh --ssh root@127.0.0.1 --ssh-port 2222
     ```
   - 或直接把 `dist/com.redwood.ipainstaller_1.0.0_iphoneos-arm64.deb` 传到手机用 Sileo / `dpkg -i` 安装。
