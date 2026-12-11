#!/bin/bash
# 一次编出 MagicArmor_0（主程序）+ vpn-helper（VPN 拨号子进程）。
# 用法：./build_vpn.sh [target]   例：./build_vpn.sh aarch64-unknown-linux-musl
# 拨号子进程的厂商 SDK 目录按架构自动选择，也可用 FMVPN_SDK_DIR 覆盖；
# 找不到对应 SDK 时只编主程序并告警（VPN 为可选功能，不阻断主流程）。
#
# 【跨发行版兼容】厂商 SDK 的 .so 是 musl ABI（NEEDED libc.so），vpn-helper 也用
# musl 动态链接。要让安装包在任意 Linux 发行版（glibc 的 Ubuntu/CentOS 等）上
# 都能运行，不依赖目标机预装 musl：
#   1) 编译时把 vpn-helper 的 ELF interpreter 设为包内路径
#      /opt/greatwall_vpn/lib/ld-musl-<arch>.so.1
#   2) 把对应架构的完整 musl libc.so 作为该 loader 拷进 SDK 目录，随包分发
#   3) 安装脚本把 SDK 的 .so（含 loader）部署到 /opt/greatwall_vpn/lib/
set -e
cd "$(dirname "$0")"

TARGET="${1:-x86_64-unknown-linux-musl}"

case "$TARGET" in
    # 各架构：SDK目录|musl加载器名|完整musl libc.so|交叉链接器
    # x86_64 用 zig cc（系统 musl-gcc 缺动态 libgcc_s，链不出动态 musl 二进制）；
    # 实测 zig 编出的二进制 + 系统 musl 1.1.24 loader 可正常启动。
    x86_64-*)      DEFAULT_SDK="vpn/lib_x86_64";       MUSL_LOADER="ld-musl-x86_64.so.1";      MUSL_LIBC="/usr/lib/x86_64-linux-musl/libc.so";                                      MUSL_LINKER="";;
    aarch64-*)     DEFAULT_SDK="vpn/lib_aarch64";      MUSL_LOADER="ld-musl-aarch64.so.1";     MUSL_LIBC="/home/zebra/aarch64-linux-musl-cross/aarch64-linux-musl/lib/libc.so";       MUSL_LINKER="/home/zebra/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc";;
    mips64el-*)    DEFAULT_SDK="sdk/vpn-mips64el";     MUSL_LOADER="ld-musl-mips64el.so.1";    MUSL_LIBC="/home/zebra/mips64el-linux-musl-cross/mips64el-linux-musl/lib/libc.so";      MUSL_LINKER="/home/zebra/mips64el-linux-musl-cross/bin/mips64el-linux-musl-gcc";;
    loongarch64-*) DEFAULT_SDK="vpn/lib_loongarch64";  MUSL_LOADER="ld-musl-loongarch64.so.1"; MUSL_LIBC="/home/zebra/loongarch64-linux-musl-cross/loongarch64-linux-musl/lib/libc.so"; MUSL_LINKER="/home/zebra/loongarch64-linux-musl-cross/bin/loongarch64-linux-musl-gcc";;
    *)             DEFAULT_SDK="sdk/vpn-unknown";      MUSL_LOADER="";                         MUSL_LIBC="";                                                                     MUSL_LINKER="";;
esac
SDK_DIR="${FMVPN_SDK_DIR:-$DEFAULT_SDK}"

echo "===== [1/2] 编译主程序 MagicArmor_0 ($TARGET) ====="
cargo zigbuild --target "$TARGET" --release

if [ -f "$SDK_DIR/libVpn.so" ]; then
    echo "===== [2/2] 编译拨号子进程 vpn-helper (SDK: $SDK_DIR) ====="

    # 链接器：用与目标 musl libc 匹配的 gcc，保证随包 loader 与二进制 ABI 一致。
    # 找不到时回退 zig cc（interpreter 仍指向包内 loader，但可能与随包 libc 版本不一致）。
    LINK_ENV=""
    if [ -n "$MUSL_LINKER" ] && command -v "$MUSL_LINKER" >/dev/null 2>&1; then
        case "$TARGET" in
            x86_64-*)      LINK_ENV="CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=$MUSL_LINKER" ;;
            aarch64-*)     LINK_ENV="CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$MUSL_LINKER" ;;
            mips64el-*)    LINK_ENV="CARGO_TARGET_MIPS64EL_UNKNOWN_LINUX_GNUABI64_LINKER=$MUSL_LINKER" ;;
            loongarch64-*) LINK_ENV="CARGO_TARGET_LOONGARCH64_UNKNOWN_LINUX_MUSL_LINKER=$MUSL_LINKER" ;;
        esac
        echo "  链接器: $MUSL_LINKER"
    else
        echo "  ⚠ 未找到交叉链接器 ($MUSL_LINKER)，回退 zig cc"
    fi

    # 自定义 ELF interpreter 指向包内路径，跨发行版不依赖系统 musl。
    RUSTFLAGS="-C target-feature=-crt-static -C link-arg=-Wl,--dynamic-linker=/opt/greatwall_vpn/lib/${MUSL_LOADER}" \
    FMVPN_SDK_DIR="$SDK_DIR" \
    env $LINK_ENV \
        cargo zigbuild -p vpn-helper --target "$TARGET" --release

    # 把完整 musl libc.so 作为 loader 拷进 SDK 目录，随包分发。
    if [ -n "$MUSL_LIBC" ] && [ -f "$MUSL_LIBC" ]; then
        echo "  随包分发 musl loader: $(basename "$MUSL_LIBC") -> $SDK_DIR/$MUSL_LOADER"
        cp -f "$MUSL_LIBC" "$SDK_DIR/$MUSL_LOADER"
        chmod 755 "$SDK_DIR/$MUSL_LOADER"
    else
        echo "  ⚠ 未找到 $TARGET 的 musl libc.so ($MUSL_LIBC)，安装包将缺 loader，目标机需自行提供 musl"
    fi

    echo "产物：target/$TARGET/release/{MagicArmor_0,vpn-helper}"
    echo "（vpn-helper 与 MagicArmorAgent 一样留在 target/ 下，由 build.sh.vpn 打包进对应平台目录）"
else
    echo "===== [2/2] 跳过 vpn-helper：$SDK_DIR/libVpn.so 不存在 ====="
    echo "如需 VPN 功能，请把该架构的 5 个 .so 放入 $SDK_DIR 后重跑，或 FMVPN_SDK_DIR=... ./build_vpn.sh $TARGET"
fi
