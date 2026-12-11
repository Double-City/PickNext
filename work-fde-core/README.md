# Payment-channel fair data exchange — core artifact

这是 `../sigconf.tex` 的 **Detailed Construction / Algebraic Batch Proof** 的可执行研究原型。它实现一次全局证明、随后任意索引（可自适应、可重复）的逐条付费恢复，以及内存中的支付通道关闭/争议状态机。核心库不含对比协议或计时驱动。

## 快速检查

需要 Rust/Cargo ≥1.88、C/C++ 编译工具链及 crates.io 依赖（已缓存时可离线）。从 `work_fde` 目录执行：

```sh
cargo test --release --locked --offline --manifest-path work-fde-core/Cargo.toml
```

首次无依赖缓存时去掉 `--offline`。测试使用随库提供的 degree-64 公共参数片段，不联网、不生成 setup、不修改参数文件。成功输出为所有 unit/integration tests 通过；一般在分钟内完成，机器/首次编译时间不同。运行新性能实验见 [bench-ours](../performance/bench-ours/README.md)，测试与实验分开。

## 密码学参数与算法

|项目|实现选择|
|---|---|
|群/曲线|BLS12-381 非对称配对；KZG/Schnorr/难题在 G1，配对另一侧在 G2|
|标量域|BLS12-381 Fr，255-bit 素数阶；规范编码 32 B|
|压缩群编码|G1 48 B，G2 96 B（Arkworks 0.4 canonical compressed）|
|安全参数|采用通常以约 128-bit 经典安全为目标的该曲线参数；不是运行时可任意调节的 λ，也不是额外安全证明|
|挑战/哈希|Merlin 域分离 Fiat–Shamir，拒绝采样至 Fr；释放绑定用 SHA3-256|
|独立基 h|BLS12-381 G1 的 SHA-256 XMD/SSWU hash-to-curve，由 CRS 和独立域标签派生|
|数据点|严格为 φ(0),…,φ(n−1)，deg φ<n；不会替换为 FFT 根的评价点|
|核心证明|5 个 G1 + 3 个 Fr，总计 **336 B**；不包括公开 A/B 向量|
|数据编码|任意文件使用 31 B/Fr 的无损打包；不能把任意 256-bit 字符串无损塞进一个 Fr|

难题为 `A_i=(x_i+r_i)g`、`B_i=r_i h`。批证明将整组难题绑定到 Cφ，使用掩蔽 KZG 打开及 Sigma 等式。每次买方 PreSign、卖方 PreVerify/Adapt，买方通过 `u=s−s̃=x_i+r_i` 和已验证的 r_i 恢复 `x_i=u−r_i`。恢复直接得到标量，不求离散对数，也不需要为了可解密性增加 range proof。

优化只改变计算方式，不改变证明关系：整数点乘积/余式树用 FFT 加速多项式乘法；连续整数点的 Lagrange 权重用阶乘和批逆元在线性时间计算；KZG 打开用合成除法；固定基乘法缓存表；群 MSM/批归一化与配对预处理。证明方利用已注册的不可变见证计算聚合值，验证方仍对公开 A/B 执行两次 MSM 和全部证明等式。

## 文件导航

|文件|职责|
|---|---|
|`src/batch_proof.rs`|难题、批证明/验证；`CommittedDataset` 缓存一次发布的整数点数据多项式和承诺|
|`src/evaluation.rs`|整数点插值/求值；乘积树、余式树、FFT 多项式乘法|
|`src/kzg.rs`|KZG Commit/Open/Verify|
|`src/parameters.rs`、`pairing.rs`|导入并验证 CRS、派生 h、计算缓存和曲线类型|
|`src/adaptor_sig.rs`、`schnorr.rs`|预签名/验证、适配、提取及普通签名|
|`src/protocol.rs`|Seller/Buyer 的 Prepare/Open/Exchange/Close 状态机|
|`src/channel.rs`|付款消息、Claim 校验、关闭/响应/超时退款逻辑|
|`src/transcript.rs`|规范编码与 Fiat–Shamir 域分离|
|`src/wire.rs`、`encoding.rs`|有界消息编码/解码，文件字节打包|
|`src/error.rs`、`lib.rs`|错误类型与模块入口|
|`tests/`、`fixtures/`|正确恢复、篡改拒绝、边界/争议路径测试及测试 CRS 来源|

## Artifact 范围与可信假设

默认 API 检查群元素及协议等式，输入失败返回错误。`benchmark-unchecked-points` 仅供与作者原有诚实点 benchmark 对齐；只在实验驱动中显式启用，不能接收网络不可信点。`wire`/CRS 导入仍验证。数据发布者身份、承诺来源、会话/通道标识唯一性及认证事件交付由宿主应用保证。

测试覆盖整个 Prepare→付款→恢复→关闭，任意/重复索引，篡改证明/消息/签名/掩码，错误 CRS/点，预算约束，拒发数据后从结算恢复，响应失败与超时退款。新 `CommittedDataset` 测试验证实际 φ(i) 与复用承诺一致；FFT 整数点插值测试至 n=4096（无需大 CRS）。这不是形式化证明或第三方安全审计。

现有 CRS 仅是研究工件，验证相邻 powers 的配对关系不能证明陷门销毁，不能用于真实资金。库不生成 setup、不提供 blockchain/consensus/RPC、持久化崩溃恢复、密钥存储或生产部署。Arkworks 运算/查表不宣称常数时间。通道计时表示 CPU 状态机计算，不代表链上延迟或 gas。参数来源见 [fixtures/README.md](fixtures/README.md)。
