# 参与梦灵开发 / Contributing to MengLing

欢迎讨论协议、报告问题、改进文档和提交代码。提交前请先搜索已有的 [Issues](https://github.com/Xiaomeng-xox/mengling/issues) 和 [Pull Requests](https://github.com/Xiaomeng-xox/mengling/pulls)。

## 讨论与反馈

- [General](https://github.com/Xiaomeng-xox/mengling/discussions/categories/general) 用于交流经验，[Q&A](https://github.com/Xiaomeng-xox/mengling/discussions/categories/q-a) 用于提问，[Ideas](https://github.com/Xiaomeng-xox/mengling/discussions/categories/ideas) 用于讨论新想法。可复现的问题请提交 Issue。
- 设计建议请说明使用场景、预期行为和兼容性影响。协议相关问题请注明[草案版本和章节](docs/protocol/v3-draft-02.md)。
- 报告故障请提供客户端及服务端版本、运行环境、最小复现步骤、预期和实际结果。日志请先脱敏。
- 安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。请勿公开真实节点配置、凭据、密钥、设备标识或用户数据。

## 提交 Pull Request

1. Fork 仓库，从最新的 `main` 创建独立分支。涉及线上格式、认证或兼容性的大改动建议先讨论。
2. 每个 PR 聚焦一个问题。按[构建说明](BUILDING.md)验证受影响的组件。修改协议时同步更新规范和测试向量。
3. 从自己的分支向本仓库的 `main` 发起 PR。说明改动原因、影响范围、测试结果及未验证项。提交后由维护者审核，是否合并由维护者决定。

在仓库根目录运行以下命令可检查协议编码示例。此脚本使用 Python 3 标准库，独立于生产实现。

```bash
python3 docs/protocol/mengling_v3_vectors.py
```

## 版权与许可

请只提交有权分享的内容，注明第三方材料的来源和许可。请在 PR 中说明贡献适用的许可。维护者会在合并前确认与[项目许可](LICENSE)的兼容性。贡献者保留原创贡献的版权，提交 PR 不转让版权，也不授予额外商业再授权权利。详见[许可说明第 7 节](LICENSING.md)。

## English

Questions, suggestions, bug reports and pull requests are welcome. For protocol changes, cite the draft section and explain compatibility. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Remove credentials and personal data from examples and logs.

Fork the repository, branch from `main` and open a focused PR against `main`. Include the rationale, impact, tests run and any gaps. Maintainers review changes before merging. State the applicable license and identify third-party sources. Contributors retain copyright. Submitting a PR grants no additional commercial relicensing rights.
