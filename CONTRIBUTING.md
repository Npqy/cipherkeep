# 参与贡献

感谢参与 CipherKeep。提交改动前，请先确认它符合 README 中的项目边界；涉及较大设计变更时，建议先创建 Issue 说明动机、兼容性和失败路径。

安全漏洞不要创建公开 Issue。请按照 [SECURITY.md](SECURITY.md) 通过 GitHub 私密漏洞报告功能提交。

## 开发环境

项目需要 Linux、稳定版 Rust 工具链，以及 Wayland/X11 和 OpenGL/EGL 开发库。具体依赖名称因发行版而异，编译错误通常会提示缺少的软件包。

```bash
git clone https://github.com/Npqy/cipherkeep.git
cd cipherkeep
cargo build
```

`rust-toolchain.toml` 会安装 `rustfmt` 和 `clippy`。首次构建需要访问 crates.io 下载依赖；CipherKeep 运行时本身不依赖网络。

## 提交前检查

请在本地运行：

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

修改 `Cargo.toml`、`Cargo.lock` 或依赖版本时，建议额外运行：

```bash
cargo install cargo-audit --locked
cargo audit
```

## 测试要求

- 加密、文件格式、路径处理、权限、原子写入或剪贴板行为的改动必须包含成功路径和失败路径测试。
- 修复 Bug 时应增加能够复现原问题的回归测试。
- 测试必须使用专门生成的密码本和测试主密码，不得使用真实凭据。
- 涉及平台行为时，请注明实际测试的发行版、桌面环境和文件系统。

## 代码与提交

- 每个提交聚焦一个明确改动，提交信息应说明改了什么以及为什么。
- 保持现有模块边界，不在 GUI 层重复实现存储或加密逻辑。
- 新增用户可见行为时同步更新 README。
- 修改文件格式、权限或安全属性时，说明兼容性和迁移方式。
- 不要提交 `target/`、`.pmb` 文件、环境变量、密钥、真实密码或个人信息。
- 提交 PR 前请处理 Clippy 警告和格式问题，并填写 PR 模板中的验证结果。

## 许可证

除非另有明确说明，你有意提交到本项目的贡献将按照仓库的 [MIT 许可证](LICENSE) 授权。
