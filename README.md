# sing-box — ZTE QUIC Stream TX Arena fork

本仓库是基于 [sing-box](https://github.com/SagerNet/sing-box) **1.14.8** 的实验分支，代号 `zx279133`，聚焦**低内存 ARM64 嵌入式设备（ZTE ONU/路由）上的 QUIC 流发送路径（TX）arena 分配与缓冲租约优化**。版本串：`1.14.8-zte-stream-tx-arena`。

**预编译二进制**：[Releases](https://github.com/lecheng2018/sing-box-zte/releases/tag/v1.14.8-zte-stream-tx-arena) —— 提供未压缩版（推荐，运行内存最优）与 UPX 压缩版（下载省 78%，但低内存设备慎用，详见 release 说明）。

> 上游说明保留在下方；本分支为研究/基准用途的实验实现。

## 相对上游的主要改动

- `third_party/quic-go`：`send_arena` / `stream_borrow` / `buffer_pool` / `send_queue` / `packet_packer` / `receive_stream` 改造，发送路径引入 arena 分配与租约（lease）机制
- `third_party/go-zx279133-sec`：新增 `seal_arena`（AEAD 批量封包）
- `third_party/quic-go/internal/handshake`：`zxsec` / `updatable_aead` 适配
- `third_party/sing` bufio：`copy_borrowed` 借用式零拷贝收发
- `third_party/sing-quic` hysteria2 client：对接 TX arena
- `common/zxsec`：zxsec AEAD / TLS1.2 / UTLS 集成层
- `go.mod` 以本地 `third_party/*` 全量 replace，仓库自包含可直接构建

共 18 个生产文件 + 6 个测试文件（清单见 `common/zxsec/` 与 `third_party/` 相关提交）。

## 构建（arm64 示例）

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags='-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.8-zte-stream-tx-arena' \
  -tags with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_gvisor \
  -o sing-box-stream-tx-arena ./cmd/sing-box
```

## 适用设备

低内存 ARM64 嵌入式设备（板测环境约 110MB 可用内存、被动散热 ~65°C）。具体 ZTE 机型信息待补充。

## 说明

- `clients/apple|android|desktop` 为上游子模块占位目录，本仓库**不包含**其内容（`.gitmodules` 仅作参考）
- 上游 sing-box 的 `release/config/config.json` 为官方示例配置，未做修改

---

# sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## Documentation

https://sing-box.sagernet.org

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```