# Mac 端 AI 协作交接手册 (`HANDOFF.md`)

本文档写给 **家里的 Mac 上的 AI 助手**。源码、核心引擎与宿主机单测已在开发端完成；你的任务是在 Mac 上用 Xcode 编译、部署到直连的 **红魔 10 Pro (`NX789J`, iOS 26.6.2 `23G90`)** 并完成真机界面实测。

---

## 0. 强制协作规则与硬件红线

1. **仓库同步地址（GitHub）**：
   - SSH：`git@github.com:chashaochang/redwood-ipa-installer.git`
   - HTTPS：`https://github.com/chashaochang/redwood-ipa-installer.git`
   - 正常使用 `git pull origin main` / `git push origin main` 同步代码与实测报告即可。
2. **NX789J 物理与系统红线**：
   - 严禁写入 `LUN 5 (sdf)`、`boot_b`、`vendor_boot_b`、Android `userdata`；
   - iOS 二进制 **严禁静态链接 `PrivateFrameworks`**（`scripts/build_macos.sh` 已内置 `otool -L` 硬拦截）；
   - **禁止使用 `NSTimer` / `dispatch_source_set_timer` 空载轮询**；
   - **真机实测门禁**：未在 NX789J 真机实际打开 `IPA 安装器` App 并通过截屏检查画面正常之前，不要向用户汇报完成。

---

## 1. 本地验证与 Xcode 编译打包

在 `redwood-ipa-installer` 根目录执行：

```bash
# 1. 拉取最新代码
git pull origin main

# 2. 运行宿主机单测（Mac 上会自动启用 ASan + UBSan）
python3 tests/test_ipa_installer_host.py

# 3. 用 Xcode iPhoneOS SDK 编译、签名、otool -L 审计并打包 .tar.gz / .deb
./scripts/build_macos.sh
```

期望输出末尾包含：
- `ALL_IPA_INSTALLER_HOST_TESTS_PASS`
- `MACOS_BUILD_AND_PACKAGE_OK`

---

## 2. 部署到 NX789J 真机

确认红魔 10 Pro 已启动进入 iOS 26 并通过 USB 连接 Mac：

```bash
# 方式 A：走 nx789j-hakios-ios26 的 Dual-CDC hot.py 通道（推荐）
./scripts/deploy_device.sh --hot-py /path/to/nx789j-hakios-ios26/scripts/host/hot.py

# 方式 B：如果已启用 SSH / hot.py tunnel
./scripts/deploy_device.sh --ssh root@127.0.0.1 --ssh-port 2222
```

部署脚本会自动校验：
1. `/var/jb/Applications/RedwoodIPAInstaller.app/rw-ipainst-helper` 权限为 `04755` (`root:wheel`)；
2. `/var/jb/usr/bin/uicache -l` 中出现 `com.redwood.RedwoodIPAInstaller`；
3. `rw-ipainst-helper list` 返回正常 JSON（含 `/private/var` `disk_free` 与已装应用列表）。

---

## 3. 真机实测验收清单（必须逐项过关）

请在真机上完成以下测试并**保存/检查真机截屏**：

1. **桌面图标与冷启打开**：
   - 桌面出现蓝色图标 **「IPA 安装器」**；
   - 点击打开后显示 `/private/var` 可用空间进度条与 **「选择 IPA 文件安装」** 按钮，无黑屏、无白屏、无闪退。
2. **「文件」App / Safari 点击 `.ipa` 唤起（核心场景）**：
   - 推入一个已砸壳 `.ipa` 测试包（例如 `vkQuake-1.2.3-iOS.ipa` 或开源小体积测试 `.ipa`）到 `/private/var/mobile/Downloads/`；
   - 在手机 **「文件」App**（或 Safari 下载列表）直接点击该 `.ipa`；
   - 验证立即切到「IPA 安装器」并弹出 **安装确认卡片**（正常显示名称、Bundle ID、大小、架构、剩余空间与 **「立即安装」** 按钮）。
3. **完成安装并启动目标 App**：
   - 点击 **「立即安装」**，观察进度条走到 `100%`；
   - 点击 **「打开应用」**，确认目标应用能正常启动且桌面可见图标。
4. **App 内选择文件 + 重签 + 卸载**：
   - 回到「IPA 安装器」，点 **「选择 IPA 文件安装」** 确认文件选择器能选中 `.ipa`；
   - 在列表左滑测试应用执行 **「卸载」**，确认桌面图标与 `/var/jb/Applications/<App>.app` 均已清除。
5. **未砸壳包保护**：
   - 若手头有 `cryptid=1` 未砸壳包，确认安装卡片会提示未砸壳并安全拦截（除非本机已配置对应账号的 `credential.bin` 且打开解密开关）。

---

## 4. 若出现报错/异常：如何回传现场证据

不要盲目大改代码；如果编译失败、助手返回错误或真机页面异常，请收集以下证据写进仓库根目录的 **`HANDOFF_REPORT.md`** 并推回 `origin`：

1. **手机端助手日志**：
   ```bash
   python3 /path/to/nx789j-hakios-ios26/scripts/host/hot.py run /var/jb/usr/bin/tail -n 120 /private/var/tmp/rw_ipainst.log
   ```
2. **命令行复现输出**（用终端直跑助手看 `PROGRESS`/`ERROR`/`RESULT`）：
   ```bash
   python3 /path/to/nx789j-hakios-ios26/scripts/host/hot.py run /var/jb/Applications/RedwoodIPAInstaller.app/rw-ipainst-helper inspect /private/var/mobile/Downloads/test.ipa
   ```
3. **崩溃日志 / 截屏**：
   - 若 App 闪退，拉取 `/private/var/mobile/Library/Logs/CrashReporter/` 或 `/private/var/tmp/crash.log`；
   - 将真机截屏保存到 `handoff_screenshots/`（勿提交大体积 `.ipa` 测试包到 Git），并在 `HANDOFF_REPORT.md` 写明现象、复现步骤与完整报错文本后推送至 `git@github.com:chashaochang/redwood-ipa-installer.git`（或 HTTPS 地址）。
