# Linux 免安装包使用指南

Portable 包解压后就能用。每个包都带有 Python 3.13、Z-SCOPE 和对应语言的工具。Windows 用户请在 WSL2 的 Linux 终端中操作。

## 1. 选对安装包

在运行 Z-SCOPE 的机器上执行 `uname -m`。从 [v1.3.8 下载页](https://github.com/zealousness/Z-Scope/releases/tag/v1.3.8) 下载对应的压缩包和 `SHA256SUMS`，放在同一目录。

| 机器架构 | C/C++ 免安装包 |
|---|---|
| x86_64 | `zscope-1.3.8-linux-x86_64-cpp-portable.tar.gz` |
| aarch64（ARM64） | `zscope-1.3.8-linux-aarch64-cpp-portable.tar.gz` |

包内已有批量索引工具、clangd、LLVM/Clang 18、gllvm、SVF 3.2、GCC/G++、CMake、Make 和 Ninja。Java 工程请参照[安装指南](../../README.md#安装指南)从源码安装。

包里没有工程本身的依赖、Gradle、CodeQL 或模型服务。完全断网时，需要事先准备工程依赖和本地可访问的模型。运行时使用宿主机的 glibc，具体兼容范围请查看对应包的 `.abi.json` 和 `.smoke.json`。

## 2. 校验文件

下面以 x86_64 的 C/C++ 包为例。请把 `package` 改成实际下载的文件名。在同一终端中依次操作，任何一步失败都先停止，核对文件后再继续。

v1.3.8 的 C/C++ 包未签名，直接用下面的命令校验压缩包即可。校验值可用于检查下载的文件是否完整。

```bash
package=zscope-1.3.8-linux-x86_64-cpp-portable.tar.gz
awk -v name="$package" '$2 == name' SHA256SUMS | sha256sum -c -
```

看到对应文件名和 `OK` 后再解压。

如果使用其他版本的签名包，先用可信的发布公钥 `public-key.pem` 和配套的 `SHA256SUMS.sig` 验证校验清单。看到 `Verified OK` 后，再按上面的方法校验压缩包。

```bash
openssl dgst -sha256 -verify public-key.pem -signature SHA256SUMS.sig SHA256SUMS
```

## 3. 解压并检查版本

```bash
tar -xzf "$package"
export PATH="$PWD/${package%.tar.gz}/bin:$PATH"
zscope --version
zscope-doctor --json-output
```

`zscope --version` 应显示与包名一致的版本。若显示旧版本，用 `command -v zscope` 检查当前命令指向哪个目录。

`export` 只对当前终端生效。要长期使用，可以把解压目录下 `bin` 的绝对路径加入 `PATH`。安装目录可以移动或只读挂载，移动后记得更新路径。工程配置、索引和报告保存在工程目录或用户目录中。

下一步可按[快速上手](../../README.md#快速上手)打开网页、连接编程助手或使用命令行。

## 4. 离线准备 Java 工程依赖（按需）

先在联网机器上准备 Maven 缓存。

```bash
zscope-maven-cache prepare --project /path/to/project --output ./project-maven-cache
```

把整个 `project-maven-cache` 目录复制到离线机器，在它的上一级目录中执行导入。

```bash
zscope-maven-cache install --source ./project-maven-cache
```

导入时会核对文件和校验值。默认缓存目录是 `~/.cache/zscope/maven`。请勿把工程的依赖缓存提交到代码仓库。

维护者如需制作安装包，请参阅 [Linux Portable 构建与发布](../agent-rules/portable-release/AGENTS.md)。
