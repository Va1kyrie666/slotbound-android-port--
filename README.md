# Slotbound → Android

把 Steam 上的 **Slotbound**（Windows / LÖVE 11.5 游戏）解包、还原、补齐原生逻辑，并重新打包成可安装的安卓 APK 的完整过程记录与工具集。

> 目标版本：Slotbound **v1.0.4**（Steam, Windows x64）
> 状态：已产出可安装 APK（103.6 MiB，`minSdk 16 / targetSdk 34`），在官方 LÖVE 11.5 运行时上运行
> 许可：MIT（仅覆盖本仓库原创代码与文档，不含任何游戏内容）

---

## 这个仓库是什么

不是"重编译"。LÖVE 游戏 = Lua 脚本 + 素材 + 运行时，所以真正的难点只有三件事：

1. **解包** —— 资源在自定义加密容器 `Slotbound.dat`（`SBDAT008`）里，AES-256-GCM 逐文件加密，密钥运行时派生；
2. **绕过完整性校验** —— 游戏校验自己的每个文件（`SBIM001` 清单 + `main.lua` 内嵌哈希）；
3. **补齐原生依赖** —— 老虎机核心概率是 exe 里的 9 个 C 函数，安卓上没有，必须重写。

详细技术细节见 **[docs/技术文档.md](docs/技术文档.md)**。

---

## 关键结论

| 项目 | 结果 |
|---|---|
| 引擎 | LÖVE 11.5，`love.dll` 与官方发行版 **SHA-256 完全一致**（只改了启动器） |
| 容器 | `SBDAT008`：56 字节头（`SBDAT008` + exe 大小 + 载荷大小）+ 索引 + 文件数据，尾部再放一份 56 字节头做校验 |
| 索引 | `SBIDX006`，条目 = `u16 len ‖ name ‖ u64 off ‖ u64 size ‖ 44B meta`，2077 条 |
| 加密 | 每文件 AES-256-GCM；`key = HMAC-SHA256(K0, "slotbound:file:v6" ‖ 索引条目)`；`AAD = 索引条目原文`；`nonce = meta[0:12]` |
| 主密钥 | 运行时派生，靠改写 exe 里两处 `call` 打点抓到（`K0 = 79a2bffc…6efefe09`） |
| 解包结果 | **2077 文件 / 135 MB / 0 损坏**（1875 PNG、73 WAV、67 LuaJIT 字节码、26 位图字体、13 JSON、8 MP3、6 OGG…） |
| 原生依赖 | `SbLuckAbi / SbLuckChance / SbLuckChoose / SbPity*` 共 9 个，签名从字节码里的 `ffi.cdef` 明文取得，用 Lua 重写并通过 `ffi.C` 代理注入 |
| 打包 | 官方 `love-11.5-android-embed.apk` 模板 + `assets/game.love` + `zipalign` + `apksigner` |

---

## 目录

```
docs/技术文档.md          完整技术文档（推荐先读这个）
tools/sbdat/              容器逆向与解包脚本（反汇编 / 注入打点 / 全量解密）
tools/love/               LÖVE 侧补丁（原生函数 Lua 实现 / 完整性校验绕过 / 打包）
tools/apk/                APK 重打包脚本
```

每个脚本的作用与输入输出见 **[tools/README.md](tools/README.md)**。

---

## 快速开始（简述）

```text
1. 复制游戏目录到工作区（不要动原目录）
2. tools/sbdat/map_slots3.py      确认 .data 里的 BCrypt 函数指针槽位
3. tools/sbdat/capture2.py        启动游戏 + 注入日志桩，抓 1518 组文件密钥
4. tools/sbdat/hook_derive.py     改写两处 call，抓主密钥 K0
5. tools/sbdat/dump_index.py      从进程内存 dump 明文索引
6. tools/sbdat/extract_all.py     全量解密 → game_love/
7. tools/love/*                   打桩（完整性校验 + 原生函数）→ game_final.love
8. 桌面验证：love.exe game_final.love
9. tools/apk/repack_apk.py → zipalign → apksigner
```

> 脚本里的路径是作者本机的绝对路径（`D:\…`），复用时改成自己的即可。

---

## 已知差异

- **概率逻辑是重写的**：原版 9 个原生函数是 x64 机器码，安卓无法运行；当前实现为「自然概率 + 4 波保底 + 幸运债」的近似版，爆率与原版不完全一致（整体更宽松）。
- 触屏按"单指触摸 = 鼠标"映射，未做手势适配。
- 安卓存档与 Steam 版不互通。
- 所有偏移只对 **v1.0.4** 有效；游戏更新后需按同一流程重新逆向。
- LuaJIT 字节码是 64 位（FR2）格式，32 位设备无法加载。

---

## Legal notice

- 本仓库**不包含**任何游戏素材、`.love`、`.dat`、`.apk`，也不包含游戏的 Lua 字节码或反编译产物 —— 它们属于发行商的版权内容，不在本项目的许可范围内。
- 脚本的用途是：**让使用者在自己的设备上运行自己合法购买的游戏**（个人备份 / 跨平台兼容）。
- 逆向过程只读取文件与进程内存，未修改原游戏文件；所有改动都在副本上完成。
- 本项目与游戏的开发者、发行商**没有任何关联**，未获其授权或背书；相关名称与商标归其各自所有者。
- 部分司法辖区对"绕过技术保护措施"有专门规定（如美国 DMCA §1201、欧盟 2009/24/EC 第 6 条）。**互操作性/备份目的在多地享有豁免，但并不统一**；使用者需自行确认所在地区的法律与游戏的 EULA，风险自负。

## License

代码与文档采用 **MIT**，见 [LICENSE](LICENSE)。

该许可只覆盖本仓库的原创内容，不授予任何第三方游戏、素材、商标或编译产物的权利。
