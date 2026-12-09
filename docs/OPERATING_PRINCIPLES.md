# Nguyên Lý Vận Hành Chuyên Sâu (Deep-Dive Operating Principles)

Tài liệu này phân tích chi tiết cơ chế hệ điều hành Windows, ngăn xếp mạng TCP/IPv6, và các thuật toán điều phối bên trong **IPv6 Shield Rotator**.

---

## 1. Tại sao mạng Wi-Fi cáp quang sinh ra được $2^{64}$ IP Dân cư miễn phí?

Hầu hết các nhà mạng FTTH hiện đại tại Việt Nam (**FPT, Viettel, VNPT**) và quốc tế đều cấp phát **Native Dual-Stack IPv6** xuống từng hộ gia đình qua giao thức **DHCPv6-PD (Prefix Delegation)** kết hợp **SLAAC (Stateless Address Autoconfiguration - RFC 4862)**.

- Thay vì chỉ cấp 1 địa chỉ duy nhất như IPv4 (phải dùng chung qua NAT44 trên cục Modem), Router Wi-Fi quảng bá (Router Advertisement) một dải mạng con **`/64` Global Unicast (`2000::/3`)** trực tiếp xuống lớp liên kết (on-link) của card Wi-Fi.
- Với 64-bit phần Host, không gian địa chỉ khả dụng là:
  $$2^{64} = 18,446,744,073,709,551,616 \text{ địa chỉ IPv6 dân cư thật}$$
- Khi Windows gắn thêm một địa chỉ bất kỳ thuộc dải `/64` này lên card Wi-Fi, nhân Windows tự động phản hồi gói tin **NDP Neighbor Solicitation (RFC 4861)** từ cục Router Wi-Fi và đi thẳng ra Internet **1-đối-1 không qua NAT66**.

---

## 2. Cô lập Nguồn theo RFC 6724 (`skipassource=true` & `store=active`)

Một lỗi nghiêm trọng của các công cụ tạo proxy IPv6 thông thường là gọi `netsh interface ipv6 add address` với tham số mặc định (`skipassource=false`, `store=persistent`):

1. **Rác cấu hình vĩnh viễn (`store=persistent`):** Ghi cứng hàng nghìn IPv6 vào Windows Registry; nếu mất điện hoặc tắt ngang, card mạng bị treo hàng loạt IP rác.
2. **Chiếm quyền IP mặc định của toàn hệ thống (`skipassource=false`):** Thuật toán **Default Address Selection (RFC 6724)** của nhân Windows lập tức chọn các IPv6 vừa thêm làm địa chỉ nguồn mặc định cho *mọi ứng dụng khác trên máy* (Zalo, Telegram, trình duyệt chính, game). Chỉ 5 giây sau, khi phần mềm xóa IP đó đi, toàn bộ kết nối của các ứng dụng ngoài Proxy bị đứt ngang (`TCP RST`)!

**Giải pháp của IPv6 Shield Rotator (`src/net_ipv6.py`):**
```text
netsh interface ipv6 add address interface=<if_idx> address=<ipv6>/64 store=active skipassource=true
```
- `store=active`: Địa chỉ chỉ nằm trên RAM của nhân TCP/IP; khởi động lại máy tự sạch 100%.
- `skipassource=true`: Nhân Windows **tuyệt đối không bao giờ** tự chọn địa chỉ này cho các tiến trình bình thường, nhưng vẫn cho phép Proxy Server chỉ định tường minh qua lời gọi hệ thống `bind((leased_ipv6, 0))` trước khi `connect()`.

---

## 3. Vượt qua độ trễ Windows NDP DAD bằng Hàng đợi Pre-Warmed Ring Pool

Trên Windows 10/11, ngay sau khi `netsh` thêm một địa chỉ IPv6, địa chỉ đó rơi vào trạng thái **`Tentative`** trong khoảng **1.0 – 1.5 giây** để thực hiện **Duplicate Address Detection (DAD)**. Nếu ứng dụng gọi `socket.bind()` trong thời gian này, nhân Winsock ném lỗi `WSAEADDRNOTAVAIL (WinError 10049)`.

```mermaid
stateDiagram-v2
    [*] --> Generating: CSPRNG 64-bit Host (Lọc sổ 50.000 Burned IPs)
    Generating --> Tentative: netsh add (store=active skipassource=true)
    Tentative --> Preferred: Probe bind((ipv6, 0)) thành công (~1.2s)
    Tentative --> Rollback: Timeout / Cancelled -> netsh delete ngay
    Preferred --> ReadyQueue: Nằm sẵn trong Pre-Warmed Pool (3 IPs)
    ReadyQueue --> Active: Đúng mốc 5.0s -> Hoán đổi con trỏ nguyên tử (0ms)
    Active --> Draining: Hết 5.0s -> Ngừng cấp kết nối mới
    Draining --> Deleted: Smart Drain (rỗi >= 1.2s hoặc >= 8.0s) & ref_count == 0
    Deleted --> [*]
```

Nhờ luôn bơm trước `pool_size = 3` địa chỉ đã đạt trạng thái `Preferred` vào `_ready_queue`, thao tác đổi IP ở mỗi chu kỳ 5 giây chỉ là phép gán con trỏ bộ nhớ `O(1)` tốn **0ms**, hoàn toàn không cần khởi động lại cổng lắng nghe `127.0.0.1:10808`.

---

## 4. Cơ chế `Smart Drain` chống kẹt Keep-Alive của Trình duyệt

Trình duyệt hiện đại giữ ngầm các đường hầm `HTTPS CONNECT` (HTTP/1.1 Keep-Alive & HTTP/2 Multiplexing) suốt nhiều phút.
- Nếu Proxy chỉ gắn IP mới cho socket mới mà bỏ mặc socket cũ: người dùng bấm F5 trên trình duyệt vẫn đi qua socket cũ → **website vẫn thấy IP cũ**!
- Ngược lại, nếu cắt phụt (`Hard Cut`) socket cũ ngay ở giây thứ 5.0: trang web đang tải dở bundle JS hoặc đang gửi form sẽ bị lỗi `ERR_CONNECTION_RESET`.

**Thuật toán `Smart Drain` (`src/pool_rotator.py` & `src/proxy_server.py`):**
1. Ngay khi `acquire_lease()` được gọi, một đối tượng `ManagedTunnel` được đăng ký ngay lập tức vào bảng tham chiếu của IP đó *trước khi* phân giải DNS và bắt tay TCP (triệt tiêu hoàn toàn race condition xóa IP giữa chừng khi đang kết nối).
2. Mỗi gói dữ liệu chạy qua bộ chuyển tiếp song công (`_relay_bidirectional`) đều gọi `tunnel.touch()` cập nhật mốc `last_activity`.
3. Khi IP cũ chuyển sang `_draining`, bộ thu gom kiểm tra mỗi `200ms`:
   - Nếu socket đang truyền dữ liệu tích cực: **cho phép truyền tiếp cho tới khi xong đợt tải**.
   - Ngay khi socket ngừng truyền dữ liệu (**idle $\ge 1.2\text{s}$**) hoặc chạm trần **`drain_max_sec` ($8.0\text{s}$)**: đóng êm đường hầm để trình duyệt tự động mở `CONNECT` mới trên IPv6 mới ở cú click kế tiếp mà không hề báo lỗi giao diện.
   - Khi toàn bộ `ManagedTunnel` trên IP cũ đóng hết (`ref_count == 0`), địa chỉ IPv6 đó lập tức bị gỡ khỏi card Wi-Fi.

---

## 5. Đa hợp Giao thức Đơn cổng (1-Byte Protocol Peek) & Che giấu IPv4 qua WARP

- **Đơn cổng `127.0.0.1:10808`:** Khi client mở kết nối TCP, máy chủ đọc đúng byte đầu tiên (`first_byte`):
  - Nếu `first_byte == 0x05`: chuyển luồng vào máy trạng thái **SOCKS5 (RFC 1928 / RFC 1929)**.
  - Mọi giá trị khác (`C` của `CONNECT`, `G` của `GET`, `P` của `POST`...): ghép trả lại `first_byte` vào bộ đệm HTTP và xử lý `HTTPS CONNECT` hoặc chuyển tiếp HTTP thuần (tự động chèn `Connection: close` và lọc bỏ header `Proxy-Authorization`).
- **Xử lý đích chỉ có IPv4 (Dual-Stack Fallback):**
  - Luôn ưu tiên truy vấn bản ghi `AAAA` (IPv6) trước.
  - Chỉ khi tên miền **hoàn toàn không có `AAAA`** (hoặc là địa chỉ IPv4 trần), Proxy mới kích hoạt `Ipv4FallbackMode`:
    - **`WARP` (Mặc định):** Điều khiển `warp-cli` chạy ở chế độ `mode proxy` trên `127.0.0.1:40000` (không tạo card TUN toàn máy nên không chạm vào định tuyến IPv6 `/64`) và nối chuỗi SOCKS5 qua Cloudflare, giấu kín 100% IPv4 thật của Wi-Fi nhà.
    - **`DIRECT`:** Kết nối trực tiếp qua IPv4 gốc của Wi-Fi.
    - **`BLOCK`:** Từ chối tuyệt đối mọi kết nối IPv4 (`HTTP 502` / `SOCKS5 0x04`).

---

## 6. Mô hình Phòng thủ Bảo mật Cục bộ & Phục hồi Sự cố (Watchdog)

1. **Chống mất mạng khi Crash (`src/win_sysproxy.py`):** Tiến trình `Watchdog` độc lập giám sát cặp `(parent_pid, create_time)`. Nếu tiến trình chính bị tắt cưỡng bức bằng Task Manager hoặc sập nguồn khi đang bật Windows System Proxy, Watchdog lập tức khôi phục khóa Registry `Internet Settings` gốc, gọi `InternetSetOptionW` làm tươi WinINet, và xóa toàn bộ IPv6 tạm trên card mạng.
2. **Bảo vệ Control Plane (`127.0.0.1:10809`):**
   - Kiểm tra chặt header `Host` chống **DNS Rebinding**.
   - Kiểm tra `Sec-Fetch-Site` và `Origin` trên mọi HTTP API (kể cả `GET /api/rotate`) chống trang web độc hại gắn thẻ `<img>` xoay trộm IP khi người dùng đang nhập OTP.
   - Kiểm tra `Origin` trước `websocket.accept()` chống **Cross-Site WebSocket Hijacking (CSWSH)** và ẩn tuyệt đối mật khẩu Proxy khỏi luồng telemetry.
   - Chặn Proxy kết nối vòng ngược vào cổng quản trị (`SelfConnectBlockedError`).
