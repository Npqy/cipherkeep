# 更新日志

本文件记录 CipherKeep 的重要用户可见变更和安全修复。版本遵循语义化版本规范。

## [0.2.1] - 2026-12-13

- 将项目版本更新为 `0.2.1`

## [0.1.4] - 2026-12-12

- 修复 `Cargo.toml` 中遗漏的 `eframe` `clipboard` feature
- 恢复图形界面的系统剪贴板复制、剪切和粘贴集成
- 不改变密码本文件格式、加密参数或安全剪贴板清理流程

## [0.1.3] - 2026-12-12

安全加固版本，不改变 PMB1 文件格式、Argon2id 参数或 XChaCha20-Poly1305 加密格式：

- 清除 egui 撤销历史中的主密码和密码本正文，并限制正文撤销深度
- 重构剪贴板复制完成确认、随机令牌、带密钥摘要和 30 秒硬截止时间
- Wayland 改用 `wl-clipboard-rs` foreground owner，复制助手在父进程退出时联动终止
- 为解锁、创建和保存任务增加协作式取消，超时后等待敏感对象释放再解除阻塞
- 增加主密码、搜索词和正文的输入字节上限
- 拒绝常见弱口令、重复模式和明显的顺序或低熵主密码
- 增加 `.cipherkeep.version` 本地回滚检测记录和明确的用户确认流程
- 增加 hardened Release 配置、CycloneDX SBOM、构建来源证明和固定版本安全工具

## [0.1.2] - 2026-12-12

- 将密码本固定保存到 `$HOME/.password/.cipherkeep.pmb`
- 移除自定义路径、文件浏览器、切换文件和最近路径配置
- 收紧密码本文件和父目录的所有者、权限及符号链接检查
- 使用不跟随符号链接的路径打开方式，并拒绝路径祖先中的符号链接
- 系统安全随机数不可用时拒绝创建或保存，不回退到弱随机数
- 将会话密钥和 Argon2 工作内存纳入内存锁定状态检查
- 内存保护降级时在界面中明确提示
- 改进 Linux 剪贴板所有权处理：复制子进程驻留到内容被替换
- 锁定或关闭密码本时立即请求清理剪贴板

## [0.1.0] - 2026-12-12

首个公开源码版本：

- 提供 Linux 图形化密码本创建、解锁、编辑、搜索、保存和锁定流程
- 使用 Argon2id 派生会话密钥，并使用 XChaCha20-Poly1305 认证加密
- 支持 PMB1 v2 格式，并兼容读取旧版 v1 文件
- 实现私密目录和文件权限检查、外部修改检测、原子创建与原子替换
- 实现空闲和窗口失焦自动锁定、关闭保存及失败保护
- 实现受限剪贴板子进程和定时条件清理
- 增加 MIT 许可证、安全策略、长期支持说明和项目文档

[0.2.1]: https://github.com/Npqy/cipherkeep/releases/tag/v0.2.1
[0.1.4]: https://github.com/Npqy/cipherkeep/releases/tag/v0.1.4
[0.1.3]: https://github.com/Npqy/cipherkeep/releases/tag/v0.1.3
[0.1.2]: https://github.com/Npqy/cipherkeep/releases/tag/v0.1.2
[0.1.0]: https://github.com/Npqy/cipherkeep/releases/tag/v0.1.0
