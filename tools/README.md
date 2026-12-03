# tools/ 脚本说明

> 全部脚本在本机 Windows 11 + Python 3.12 上验证过。路径写死为作者本机路径（`D:\…`、`E:\Steam\…`），复用时请改成自己的。
> 依赖：`capstone`、`keystone-engine`、`pycryptodome`。

---

## sbdat/ —— 容器逆向与解包

| 脚本 | 作用 | 输入 → 输出 |
|---|---|---|
| `pe_probe.py` | 解析 PE 节表、找字符串所在的 VA | `Slotbound.exe` → 控制台 |
| `dump.py` | 反汇编 `.text`，并把 `call qword ptr [rip+X]` 解析成 `DLL!函数名` | `dump.py <起始VA> <结束VA>` |
| `disasm_probe.py` | 全 `.text` 扫描，找引用某个字符串的代码 | 定位 `SBDAT008` 校验逻辑 |
| `find_calls.py` | 列出某函数的所有调用点 | 定位 `0x6A10` 的两个 `call` |
| `exports.py` | 解析导出表 | 拿到 9 个 `Sb*` 函数 RVA |
| `map_slots3.py` | 在目标进程里把 `.data+0x22B60` 的槽位与 `bcrypt.dll` 导出名对上 | `pid bcrypt_base exe_base` |
| `inject_hooks.py` | 往进程注入 4 个 BCrypt 日志桩（Decrypt / GenKey / CreateHash / HashData），桩用 keystone 汇编生成 | 目标进程 → 日志页 `0x3000001000` |
| `capture2.py` | 一键：启动游戏 → 等槽位解析 → 注入全部桩 → 读日志 | → `capture.json` |
| `hook_derive.py` | 把 `0x3930` / `0x40FE` 两处 `call 0x6A10` 改成 `call 桩`，记录传入的 32 字节密钥 | → 日志记录 `0x4B` |
| `read_derive.py` | 读日志、去重、验证 `HMAC(K0, "slotbound:file:v6"‖entry)` | → 打印主密钥 |
| `dump_index.py` | 在进程内存里搜 `SBIDX006`，dump 明文索引并解析 | → `index_current.bin/json` |
| `extract_all.py` | **核心**：按索引逐条派生密钥 + AES-GCM 解密 | `index_current.json` + `master.txt` → `game_love/` |
| `probe_index.py` / `index_layout.py` / `reconcile.py` | 早期格式摸索（条目长度、对齐、偏移对账） | 保留作过程记录 |
| `probe_decrypt.py` / `verify_frame.py` / `pair_analyze.py` | 早期帧格式验证（nonce/tag/AAD 组合枚举） | 保留作过程记录 |
| `find_master3.py` | 早期"从 HashData 输入里找密钥"的尝试（失败，见 docs/失败路径记录.md） | — |

### 需要的两个小文件

- `master.txt`：32 字节主密钥的 hex（抓到后保存）
- `index_current.json`：`[[name, off, size, meta_hex], …]`，由 `dump_index.py` 生成

---

## love/ —— LÖVE 侧补丁

| 文件 | 作用 |
|---|---|
| `luck_native.lua` | 9 个原生函数（`SbLuck*` / `SbPity*`）的纯 Lua 实现 + 诊断函数桩 |
| `wrapper_final.lua` | 作为新的 `main.lua`：把 `ffi.C` 换成代理表（命中 Lua 实现就返回），然后加载 `main_real.lua`（原版 main） |
| `integrity_stub.lua` | 替换 `src/release_integrity.lua`，`verify()` 直接返回 true |
| `patch_main_hash.py` | 把 `main.lua` 里内嵌的"校验器 SHA-256"常量替换成桩的哈希（等长替换） |
| `fix_manifest.py` | 修改 `release_integrity_manifest.bin` 里某个文件的 `sha256`/`size` 行（备用方案） |
| `make_love_final.py` | 打包 `game_final.love`：原 `main.lua` → `main_real.lua`，注入 wrapper 与 `luck_native.lua` |
| `luck_orig.lua` | 原版 `luck.lua` 的字节码副本（仅供分析 `ffi.cdef`，**不要打包**） |

---

## apk/ —— 打包

| 脚本 | 作用 |
|---|---|
| `repack_apk.py` | 解包 `love-11.5-android-embed.apk` → 去掉旧签名 → 写入 `assets/game.love` → 重新压缩 |

打包完整命令见 `docs/技术文档.md` 第 8 节（`zipalign` → `apksigner`）。

---

## 注意

- 所有注入都只改**运行时内存**，不改磁盘上的 exe / dat。
- 抓密钥需要游戏处于运行状态；`capture2.py` 会自动启动一份**副本**（工作目录独立、`%APPDATA%` 重定向），不会污染玩家存档。
- 偏移全部对应 **v1.0.4**；换版本需重新跑第 2–5 步。
