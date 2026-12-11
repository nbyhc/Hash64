# Hash64

原生 64 位 Windows 文件哈希计算器，纯 C + Win32 API 编写，无第三方加密库。
体积约 47 KB，单文件运行，仅依赖系统 DLL。

## 功能

- 四种哈希：CRC32 / MD5 / SHA1 / SHA-256，一次读盘同时算出全部结果
- 批量计算：多选文件、拖入文件或文件夹
- 流式读取，支持大于 4 GB 的文件
- 多线程并行处理多个文件，可随时停止
- 结果可复制到剪贴板（Unicode）或保存为 UTF-8 文本
- 输出项可勾选：文件版本 / 修改日期 / MD5 / SHA1 / CRC32 / SHA-256
- 双进度条（进度 / 完成），现代视觉样式，中文界面
- 启动窗口默认屏幕居中

## 编译

工具链：[MinGW-w64](https://www.mingw-w64.org/)（GCC，x86_64 目标）。
本机使用 `D:\Maker\Coding\mingw64`。

直接双击 `build.bat`，或手动执行：

```bat
windres -i hash64.rc -o hash64.res -O coff
gcc -m64 -Os -s -static -mwindows hash64.c hash64.res -o Hash64.exe -lcomctl32 -lversion -lshell32 -lcomdlg32
```

编译参数说明：`-m64` 生成原生 64 位程序，`-Os -s` 压缩体积，`-static` 静态链接运行库（免带 DLL），`-mwindows` 不显示控制台窗口。

## 源码结构

| 文件 | 说明 |
|---|---|
| `hash64.c` | 全部逻辑：界面消息、哈希算法、文件处理、多线程 |
| `hash64.rc` | 对话框资源、控件布局、版本信息、图标引用 |
| `ids.h` | 控件 ID 定义 |
| `app.manifest` | Common Controls v6 视觉样式清单 |
| `app.ico` | 程序图标 |
| `build.bat` | 一键构建脚本（工具链路径写死在文件内，可按需修改） |
| `Hash64.exe` | 成品 |

## 用法

1. 运行 `Hash64.exe`
2. 点「浏览...」选择文件，或把文件 / 文件夹拖进窗口
3. 需要的信息在下方勾选，结果实时显示在文本框
4. 「复制」写入剪贴板，「保存...」导出 txt，「清除」清空，「停止」中止计算
